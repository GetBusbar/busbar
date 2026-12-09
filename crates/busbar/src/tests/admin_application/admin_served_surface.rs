// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The administrative error surface and its OpenAPI document, on the served router of the actual
//! root (P095-42, the native re-proof of the admin_cross_plane rows deleted with the linked doors).
//!
//! Every served case runs in a child process of its own: each child composes one actual root
//! over the actual Store, and the per-principal mutation budget (10/min config, 60/min CRUD) is
//! the root's, so a batch never spends another batch's budget.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_contract::json;
use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};
use busbar_core_admin::v1::contract::taxonomy::{declared_errors, DocErr, MethodTag};
use busbar_core_admin::v1::contract::ADMIN_PREFIX;

/// The operator credential every served case presents.
const TOKEN: &str = "p095-42-admin-token";
/// A quoted generation no root is at: stale for every `If-Match` reader.
const STALE: &str = "\"999999\"";
/// A key ETag no live key carries.
const KEY_STALE: &str = "\"00000000000000ff\"";
/// Not a quoted entity tag.
const BAD_ETAG: &str = "not-an-etag";
/// An `Idempotency-Key` the contract refuses (a space is outside its alphabet).
const MALFORMED_IDEMPOTENCY_KEY: &str = "two words";
/// A key id that names no key.
const MISSING_KEY: &str = "vk_0000000000000000";
/// A section key no core section and no other plane takes: the fixture plane's.
pub(crate) const PROBE_SECTION: &str = "p095-probe";
/// Well-formed keyset cursors (`k1.<op>.<filter digest>.<hex last key>`, key `a`) issued for
/// another list, or under other filters, than the one each case sends them to.
const GROUPS_CURSOR: &str = "k1.groups..61";
const KEYS_CURSOR: &str = "k1.keys.0000000000000000.61";
const AUDIT_CURSOR: &str = "k1.audit.0000000000000000.61";
const PLUGINS_CURSOR: &str = "k1.plugins.0000000000000000.61";

// ---------------------------------------------------------------------------------------------
// The served actual root.
// ---------------------------------------------------------------------------------------------

/// How one child's actual root is composed.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
struct Shape {
    /// No `auth.signing_key`: signed minting has no key.
    no_signer: bool,
    /// The fixture plane's section is configured on the serving App.
    probe_plane: bool,
    /// The App was started from config files on disk that no longer parse.
    broken_disk: bool,
    /// The App was started without config files (the ephemeral mode): no disk base.
    ephemeral: bool,
    /// The App serves with governance off: no key verb has a key store.
    no_governance: bool,
    /// The App has no writable overlay Store.
    no_overlay: bool,
    /// The deployment installs the LLM plane (its `pools` block over one catalog provider).
    llm_plane: bool,
}

struct Served {
    addr: std::net::SocketAddr,
    handle: tokio::task::JoinHandle<()>,
    client: reqwest::Client,
    _kept: crate::distribution::rig::native_admin::Kept,
    /// The configuration document the root was started from.
    document: json::Value,
}

/// One answer, as the wire carried it.
#[derive(Clone, Debug)]
struct Answer {
    status: u16,
    content_type: String,
    request_id: String,
    etag: String,
    text: String,
    body: json::Value,
}

impl Answer {
    fn code(&self) -> Option<&str> {
        self.body["error"]["code"].as_str()
    }

    fn reason(&self) -> Option<&str> {
        self.body["error"]["reason"].as_str()
    }
}

impl Served {
    async fn call(
        &self,
        method: &str,
        path: &str,
        if_match: Option<&str>,
        body: Option<&str>,
    ) -> Answer {
        self.try_call(method, path, if_match, body)
            .await
            .unwrap_or_else(|error| panic!("the served root answers {method} {path}: {error}"))
    }

    /// One request; a connection that ends without an answer is the `Err`.
    async fn try_call(
        &self,
        method: &str,
        path: &str,
        if_match: Option<&str>,
        body: Option<&str>,
    ) -> Result<Answer, String> {
        self.try_call_keyed(method, path, if_match, None, body)
            .await
    }

    /// [`Self::try_call`] carrying an `Idempotency-Key` header when one is given.
    async fn try_call_keyed(
        &self,
        method: &str,
        path: &str,
        if_match: Option<&str>,
        idempotency_key: Option<&str>,
        body: Option<&str>,
    ) -> Result<Answer, String> {
        let mut request = self
            .client
            .request(
                reqwest::Method::from_bytes(method.as_bytes()).expect("an HTTP method"),
                format!("http://{}{ADMIN_PREFIX}{path}", self.addr),
            )
            .header("authorization", format!("Bearer {TOKEN}"));
        if let Some(tag) = if_match {
            request = request.header("if-match", tag);
        }
        if let Some(key) = idempotency_key {
            request = request.header("idempotency-key", key);
        }
        if let Some(body) = body {
            request = request
                .header("content-type", "application/json")
                .body(body.to_string());
        }
        let response = request.send().await.map_err(|e| format!("{e:?}"))?;
        let status = response.status().as_u16();
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };
        let content_type = header("content-type");
        let request_id = header("x-request-id");
        let etag = header("etag");
        let bytes = response.bytes().await.map_err(|e| format!("{e:?}"))?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let body = json::parse_value(&bytes).unwrap_or_default();
        Ok(Answer {
            status,
            content_type,
            request_id,
            etag,
            text,
            body,
        })
    }

    /// `body` with its `{store}`, `{plugins}` and `{identity-providers}` placeholders replaced by
    /// those sections of the document this root was started from, and `{document-without-operator}`
    /// by that whole document with its identity-provider definitions removed (a complete
    /// configuration that builds, minus the operator the files define).
    fn filled(&self, body: &str) -> String {
        let mut without_operator = self.document.clone();
        without_operator["identity-providers"] = json::json!({});
        let body = body.replace(
            "{document-without-operator}",
            &json::to_string(&without_operator).expect("the document serializes"),
        );
        ["store", "plugins", "identity-providers"]
            .into_iter()
            .fold(body, |body, section| {
                body.replace(
                    &format!("{{{section}}}"),
                    &json::to_string(&self.document[section]).expect("a section serializes"),
                )
            })
    }

    /// A setup write that must succeed.
    async fn must(&self, method: &str, path: &str, body: &str) -> json::Value {
        let answer = self.call(method, path, None, Some(body)).await;
        assert!(
            (200..300).contains(&answer.status),
            "fixture {method} {path} {body}: {} {}",
            answer.status,
            answer.text
        );
        answer.body
    }

    fn finish(self) {
        self.handle.abort();
    }
}

/// Compose the real root over the actual Store, shaped as asked, hydrate it and serve it.
async fn serve(tag: &str, shape: Shape) -> Served {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(tag);
    assert!(
        settings.is_object(),
        "the actual Store settings are an object"
    );
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    std::fs::write(&signing_key, hex::encode([0x42u8; 32])).expect("write the signing input");
    std::fs::write(&operator_token, TOKEN).expect("write the operator input");
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let plugin_document = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    // The data listener admits the anonymous caller with no grant (this file serves admin only);
    // admin requests are judged by `admin_auth` alone.
    let auth = if shape.no_signer {
        json::json!({ "chain": ["anonymous"], "admin_auth": [operator] })
    } else {
        json::json!({
            "chain": ["anonymous"], "admin_auth": [operator], "signing_key": { "file": signing_key }
        })
    };
    let mut document = json::json!({
        "providers": {},
        "auth": auth,
        "store": { "module": module, "settings": settings },
        "plugins": plugin_document,
        "advanced": {},
        "groups": { "team": { "limits": [] } },
        "identity-providers": {},
    });
    // The fixture's listeners serve plaintext deliberately; the files state that acceptance, so a
    // generation built on them is judged as the serving one was (BUSBAR-3172 otherwise).
    let plaintext = json::json!({ "accept": ["plaintext"], "reason": "test fixture listener" });
    document["listen_insecure_transport"] = plaintext.clone();
    document["admin_listen_insecure_transport"] = plaintext;
    document["identity-providers"][operator] = json::json!({
        "module": operator,
        "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    // The LLM plane is installed by its `pools` block: one model over one catalog provider.
    let catalog = if shape.llm_plane {
        let key = directory.join("example-provider-key");
        std::fs::write(&key, "unused-provider-key").expect("write the provider key input");
        document["providers"] = json::json!({ "spare": { "api_key": { "file": key } } });
        document["pools"] = json::json!({
            "models": { "a": { "provider": "spare" } },
            // Not named `work`: that key of a plane block is the reserved work bounds, never a pool.
            "shared": { "members": [{ "model": "a" }] },
        });
        json::json!({ "spare": { "protocol": "openai", "base_url": "http://127.0.0.1:1/" } })
    } else {
        json::json!({})
    };

    // The App is started from files on disk, as a writable deployment is: every configuration
    // write builds its next generation on this base (an App started without files is the
    // ephemeral mode, which refuses those writes before their own checks run).
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(
        &config_path,
        json::to_string(&document).expect("the document serializes"),
    )
    .expect("write the config file");
    std::fs::write(
        &providers_path,
        json::to_string(&catalog).expect("the catalog serializes"),
    )
    .expect("write the providers file");
    let started = document.clone();
    let serving = crate::distribution::rig::native_admin::AdminServing::new(
        document,
        crate::root::test_plugins::trusted_config(&directory),
    );
    let serving = if shape.llm_plane {
        serving.providers(
            json::from_value(&catalog).expect("the provider catalog reads as definitions"),
        )
    } else {
        serving
    };
    let serving = if shape.no_overlay {
        serving.without_overlay()
    } else {
        serving
    };
    let serving = if shape.ephemeral {
        serving
    } else {
        serving.config_paths(Some(config_path), Some(providers_path))
    };
    let (mut app, prepared) = crate::distribution::rig::native_admin::prepare(serving).await;
    if shape.probe_plane {
        app.plane_sections
            .get_or_insert_with(Default::default)
            .insert(PROBE_SECTION);
    }
    if shape.broken_disk {
        // The files the App was started from, edited on disk into a document that cannot be
        // read: what a reload reads is this, not the serving generation.
        let config_path = directory.join("config.yaml");
        let providers_path = directory.join("providers.yaml");
        std::fs::write(&config_path, "this: [is not: valid: yaml\n").expect("write config");
        std::fs::write(&providers_path, "providers: {}\n").expect("write providers");
        app.config_path = Some(config_path);
        app.providers_path = Some(providers_path);
    }
    let served = prepared.serve(app).await;
    if shape.no_governance {
        served.edit_app(|app| app.governance = None).await;
    }
    let (addr, handle, kept) = served.into_parts();
    Served {
        addr,
        handle,
        // One connection per request: a refusal answered before its request body is read closes
        // that connection, and a pooled client could send the next case on it as it closes.
        client: reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .pool_max_idle_per_host(0)
            .build()
            .expect("the bounded client builds"),
        _kept: kept,
        document: started,
    }
}

// ---------------------------------------------------------------------------------------------
// Child processes: one actual root each.
// ---------------------------------------------------------------------------------------------

const OBS: &str = "P095-42-OBS ";
const DONE: &str = "P095-42-CHILD-DONE ";

/// Run this exact test once per value of `var`, each in its own process, and return every
/// observation line the children printed. A child that fails, times out or does not finish fails
/// the parent.
fn run_children(var: &str, values: &[String], budget: std::time::Duration) -> Vec<json::Value> {
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let name = std::thread::current()
        .name()
        .expect("the test runner names its exact test thread")
        .to_string();
    let mut seen = Vec::new();
    for value in values {
        let mut child = Child(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &name, "--nocapture"])
                .env(var, value)
                // These roots witness the unsupervised restart refusal, regardless of the runner.
                .env_remove("INVOCATION_ID")
                .env_remove("KUBERNETES_SERVICE_HOST")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("start the child root"),
        );
        let mut stdout = child
            .0
            .stdout
            .take()
            .expect("the child has captured stdout");
        let reader = std::thread::spawn(move || {
            use std::io::Read;
            let mut output = String::new();
            stdout.read_to_string(&mut output).unwrap();
            output
        });
        let until = std::time::Instant::now() + budget;
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                std::time::Instant::now() < until,
                "child {var}={value} timed out"
            );
            std::thread::park_timeout(std::time::Duration::from_millis(5));
        };
        let output = reader.join().expect("the child observation stream reads");
        assert!(
            status.success(),
            "child {var}={value} failed: {status}: {output}"
        );
        if busbar_plugin_loader::test_host::dropped_in_plugins_skipped(&output) {
            crate::root::exit::needs_dropped_in_plugins("what its child needs");
        }
        assert!(
            output.lines().any(|l| l == format!("{DONE}{value}")),
            "child {var}={value} did not finish its cases: {output}"
        );
        seen.extend(output.lines().filter_map(|l| {
            l.strip_prefix(OBS)
                .map(|o| json::parse_value(o.as_bytes()).expect("an observation line parses"))
        }));
    }
    seen
}

// ---------------------------------------------------------------------------------------------
// The error-surface cases.
// ---------------------------------------------------------------------------------------------

/// One request against one operation, and the declared answer it must get.
#[derive(Clone)]
struct Case {
    label: &'static str,
    method: &'static str,
    /// The operation's path template, relative to the admin prefix (the document's key).
    template: &'static str,
    path: String,
    if_match: Option<&'static str>,
    /// The `Idempotency-Key` the request carries, if any.
    idempotency_key: Option<&'static str>,
    body: Option<String>,
    status: u16,
    code: &'static str,
    reason: &'static str,
    /// The root the case is answered by: the default disk-backed root unless [`on`] says otherwise.
    shape: Shape,
}

/// `case`, answered by a root of `shape`.
fn on(shape: Shape, case: Case) -> Case {
    Case { shape, ..case }
}

/// The default root: disk-backed, governed, with a signing key and a writable overlay.
const BASE: Shape = Shape {
    no_signer: false,
    probe_plane: false,
    broken_disk: false,
    ephemeral: false,
    no_governance: false,
    no_overlay: false,
    llm_plane: false,
};
/// The root started without config files.
const EPHEMERAL: Shape = Shape {
    ephemeral: true,
    ..BASE
};
/// The root whose config files no longer read.
const BROKEN_DISK: Shape = Shape {
    broken_disk: true,
    ..BASE
};
/// The root with no `auth.signing_key`.
const NO_SIGNER: Shape = Shape {
    no_signer: true,
    ..BASE
};
/// The root serving with governance off.
const NO_GOVERNANCE: Shape = Shape {
    no_governance: true,
    ..BASE
};
/// The root with no writable overlay Store.
const NO_OVERLAY: Shape = Shape {
    no_overlay: true,
    ..BASE
};
/// The root that installs the LLM plane.
const LLM_PLANE: Shape = Shape {
    llm_plane: true,
    ..BASE
};

/// `c!(label, method, template, path, if_match, body, status, code, reason)`: one [`Case`] on the
/// default root.
macro_rules! c {
    ($label:expr, $method:expr, $template:expr, $path:expr, $if_match:expr, $body:expr,
     $status:expr, $code:expr, $reason:expr $(,)?) => {
        Case {
            label: $label,
            method: $method,
            template: $template,
            path: String::from($path),
            if_match: $if_match,
            idempotency_key: None,
            body: Option::<&str>::map($body, str::to_string),
            status: $status,
            code: $code,
            reason: $reason,
            shape: BASE,
        }
    };
}

const BAD: u16 = 400;
const MISSING: u16 = 404;
const CONFLICT: u16 = 409;
const INVALID: &str = "invalid_request";
const NOT_FOUND: &str = "not_found";
const VERSION: &str = "version_conflict";
const TERMINAL: &str = "conflict";

/// The served root's error cases (governance on, a signing key, the base group `team`). The
/// fixture writes before each batch: groups `og`, `og-child` (parent `og`), `bound` (a key bound
/// to it), and the keys `live` and `gone` (revoked);
/// `{live}` and `{gone}` are their ids. Cases of another root shape follow, each set answered by
/// a root of its own.
fn surface_cases() -> Vec<Case> {
    let overlong = format!("vk_{}", "a".repeat(200));
    let o = |p: &str| p.replace("{overlong}", &overlong);
    let g = Some(r#"{"config":{"parent":"team"}}"#);
    let mut cases = vec![
        // groups
        c!("groups_list_bad_cursor", "GET", "/groups", "/groups?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        c!("groups_list_bad_limit", "GET", "/groups", "/groups?limit=abc", None, None, BAD, INVALID, "invalid_query_value"),
        c!("groups_list_foreign_cursor", "GET", "/groups", format!("/groups?cursor={KEYS_CURSOR}"), None, None, BAD, INVALID, "cursor_mismatch"),
        c!("groups_post_bad_body", "POST", "/groups", "/groups", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("groups_post_invalid_tree", "POST", "/groups", "/groups", None, Some(r#"{"name":"x","config":{"parent":"ghost"}}"#), BAD, INVALID, "invalid_tree"),
        c!("groups_post_base_defined", "POST", "/groups", "/groups", None, Some(r#"{"name":"team","config":{}}"#), CONFLICT, TERMINAL, "base_defined"),
        c!("groups_post_bad_if_match", "POST", "/groups", "/groups", Some(BAD_ETAG), Some(r#"{"name":"z","config":{"parent":"team"}}"#), BAD, INVALID, "malformed_if_match"),
        c!("groups_post_stale", "POST", "/groups", "/groups", Some(STALE), Some(r#"{"name":"z","config":{"parent":"team"}}"#), CONFLICT, VERSION, "stale_if_match"),
        c!("groups_get_unknown", "GET", "/groups/{name}", "/groups/ghost", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("groups_usage_unknown", "GET", "/groups/{name}/usage", "/groups/ghost/usage", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("groups_put_bad_body", "PUT", "/groups/{name}", "/groups/og", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("groups_put_invalid_tree", "PUT", "/groups/{name}", "/groups/og", None, Some(r#"{"config":{"parent":"ghost"}}"#), BAD, INVALID, "invalid_tree"),
        c!("groups_put_bad_if_match", "PUT", "/groups/{name}", "/groups/og", Some(BAD_ETAG), g, BAD, INVALID, "malformed_if_match"),
        c!("groups_put_unknown", "PUT", "/groups/{name}", "/groups/ghost", None, g, MISSING, NOT_FOUND, "unknown_resource"),
        c!("groups_put_base_defined", "PUT", "/groups/{name}", "/groups/team", None, Some(r#"{"config":{}}"#), CONFLICT, TERMINAL, "base_defined"),
        c!("groups_put_stale", "PUT", "/groups/{name}", "/groups/og", Some(STALE), g, CONFLICT, VERSION, "stale_if_match"),
        c!("groups_patch_bad_body", "PATCH", "/groups/{name}", "/groups/og", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("groups_patch_invalid_tree", "PATCH", "/groups/{name}", "/groups/og", None, Some(r#"{"parent":"ghost"}"#), BAD, INVALID, "invalid_tree"),
        c!("groups_patch_bad_if_match", "PATCH", "/groups/{name}", "/groups/og", Some(BAD_ETAG), Some("{}"), BAD, INVALID, "malformed_if_match"),
        c!("groups_patch_unknown", "PATCH", "/groups/{name}", "/groups/ghost", None, Some("{}"), MISSING, NOT_FOUND, "unknown_resource"),
        c!("groups_patch_base_defined", "PATCH", "/groups/{name}", "/groups/team", None, Some("{}"), CONFLICT, TERMINAL, "base_defined"),
        c!("groups_patch_stale", "PATCH", "/groups/{name}", "/groups/og", Some(STALE), Some("{}"), CONFLICT, VERSION, "stale_if_match"),
        c!("groups_delete_bad_if_match", "DELETE", "/groups/{name}", "/groups/og", Some(BAD_ETAG), None, BAD, INVALID, "malformed_if_match"),
        c!("groups_delete_unknown", "DELETE", "/groups/{name}", "/groups/ghost", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("groups_delete_base_defined", "DELETE", "/groups/{name}", "/groups/team", None, None, CONFLICT, TERMINAL, "base_defined"),
        c!("groups_delete_still_parent", "DELETE", "/groups/{name}", "/groups/og", None, None, CONFLICT, TERMINAL, "still_parent"),
        c!("groups_delete_bound_keys", "DELETE", "/groups/{name}", "/groups/bound", None, None, CONFLICT, TERMINAL, "bound_keys"),
        c!("groups_delete_stale", "DELETE", "/groups/{name}", "/groups/og", Some(STALE), None, CONFLICT, VERSION, "stale_if_match"),
        // hooks (`ghost` is no hook)
        c!("hooks_list_bad_limit", "GET", "/hooks", "/hooks?limit=abc", None, None, BAD, INVALID, "invalid_query_value"),
        c!("hooks_list_bad_cursor", "GET", "/hooks", "/hooks?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        c!("hooks_list_foreign_cursor", "GET", "/hooks", format!("/hooks?cursor={GROUPS_CURSOR}"), None, None, BAD, INVALID, "cursor_mismatch"),
        c!("hooks_post_bad_body", "POST", "/hooks", "/hooks", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("hooks_post_bad_if_match", "POST", "/hooks", "/hooks", Some(BAD_ETAG), Some(r#"{"name":"h","config":{}}"#), BAD, INVALID, "malformed_if_match"),
        c!("hooks_post_stale", "POST", "/hooks", "/hooks", Some(STALE), Some(r#"{"name":"h","config":{}}"#), CONFLICT, VERSION, "stale_if_match"),
        c!("hooks_get_unknown", "GET", "/hooks/{name}", "/hooks/ghost", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("hooks_health_unknown", "GET", "/hooks/{name}/health", "/hooks/ghost/health", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("hooks_schema_unknown", "GET", "/hooks/{name}/schema", "/hooks/ghost/schema", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("hooks_status_unknown", "GET", "/hooks/{name}/status", "/hooks/ghost/status", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("hooks_put_bad_body", "PUT", "/hooks/{name}", "/hooks/ghost", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("hooks_put_bad_if_match", "PUT", "/hooks/{name}", "/hooks/ghost", Some(BAD_ETAG), Some(r#"{"config":{}}"#), BAD, INVALID, "malformed_if_match"),
        c!("hooks_put_stale", "PUT", "/hooks/{name}", "/hooks/ghost", Some(STALE), Some(r#"{"config":{}}"#), CONFLICT, VERSION, "stale_if_match"),
        c!("hooks_delete_bad_if_match", "DELETE", "/hooks/{name}", "/hooks/ghost", Some(BAD_ETAG), None, BAD, INVALID, "malformed_if_match"),
        c!("hooks_delete_unknown", "DELETE", "/hooks/{name}", "/hooks/ghost", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("hooks_delete_stale", "DELETE", "/hooks/{name}", "/hooks/ghost", Some(STALE), None, CONFLICT, VERSION, "stale_if_match"),
        c!("hook_settings_bad_body", "PATCH", "/hooks/{name}/settings", "/hooks/ghost/settings", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("hook_settings_bad_if_match", "PATCH", "/hooks/{name}/settings", "/hooks/ghost/settings", Some(BAD_ETAG), Some(r#"{"settings":{}}"#), BAD, INVALID, "malformed_if_match"),
        c!("hook_settings_unknown", "PATCH", "/hooks/{name}/settings", "/hooks/ghost/settings", None, Some(r#"{"settings":{}}"#), MISSING, NOT_FOUND, "unknown_resource"),
        c!("hook_settings_stale", "PATCH", "/hooks/{name}/settings", "/hooks/ghost/settings", Some(STALE), Some(r#"{"settings":{}}"#), CONFLICT, VERSION, "stale_if_match"),
        c!("attach_put_bad_body", "PUT", "/hooks/{name}/attachments/{target}", "/hooks/ghost/attachments/t", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("attach_put_bad_if_match", "PUT", "/hooks/{name}/attachments/{target}", "/hooks/ghost/attachments/t", Some(BAD_ETAG), Some("{}"), BAD, INVALID, "malformed_if_match"),
        c!("attach_put_unknown", "PUT", "/hooks/{name}/attachments/{target}", "/hooks/ghost/attachments/t", None, Some(r#"{"position":"last"}"#), MISSING, NOT_FOUND, "unknown_resource"),
        c!("attach_put_stale", "PUT", "/hooks/{name}/attachments/{target}", "/hooks/ghost/attachments/t", Some(STALE), Some("{}"), CONFLICT, VERSION, "stale_if_match"),
        c!("attach_delete_bad_if_match", "DELETE", "/hooks/{name}/attachments/{target}", "/hooks/ghost/attachments/t", Some(BAD_ETAG), None, BAD, INVALID, "malformed_if_match"),
        c!("attach_delete_unknown", "DELETE", "/hooks/{name}/attachments/{target}", "/hooks/ghost/attachments/t", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("attach_delete_stale", "DELETE", "/hooks/{name}/attachments/{target}", "/hooks/ghost/attachments/t", Some(STALE), None, CONFLICT, VERSION, "stale_if_match"),
        // configuration
        c!("apply_bad_body", "POST", "/config/apply", "/config/apply", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("apply_bad_if_match", "POST", "/config/apply", "/config/apply", Some(BAD_ETAG), Some("{}"), BAD, INVALID, "malformed_if_match"),
        c!("apply_stale", "POST", "/config/apply", "/config/apply", Some(STALE), Some("{}"), CONFLICT, VERSION, "stale_if_match"),
        c!("rollback_bad_body", "POST", "/config/rollback", "/config/rollback", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("rollback_bad_if_match", "POST", "/config/rollback", "/config/rollback", Some(BAD_ETAG), Some(r#"{"version":1}"#), BAD, INVALID, "malformed_if_match"),
        c!("rollback_stale", "POST", "/config/rollback", "/config/rollback", Some(STALE), Some(r#"{"version":1}"#), CONFLICT, VERSION, "stale_if_match"),
        c!("rollback_unknown", "POST", "/config/rollback", "/config/rollback", None, Some(r#"{"version":424242}"#), MISSING, NOT_FOUND, "unknown_resource"),
        c!("settings_bad_body", "PUT", "/config/settings", "/config/settings", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("settings_bad_if_match", "PUT", "/config/settings", "/config/settings", Some(BAD_ETAG), Some("{}"), BAD, INVALID, "malformed_if_match"),
        c!("settings_stale", "PUT", "/config/settings", "/config/settings", Some(STALE), Some("{}"), CONFLICT, VERSION, "stale_if_match"),
        c!("validate_bad_body", "POST", "/config/validate", "/config/validate", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("diff_missing_query", "GET", "/config/diff", "/config/diff", None, None, BAD, INVALID, "missing_required_query"),
        c!("diff_unknown", "GET", "/config/diff", "/config/diff?from=900&to=901", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("versions_bad_cursor", "GET", "/config/versions", "/config/versions?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        c!("versions_bad_limit", "GET", "/config/versions", "/config/versions?limit=abc", None, None, BAD, INVALID, "invalid_query_value"),
        c!("versions_foreign_cursor", "GET", "/config/versions", format!("/config/versions?cursor={GROUPS_CURSOR}"), None, None, BAD, INVALID, "cursor_mismatch"),
        c!("version_non_numeric", "GET", "/config/versions/{v}", "/config/versions/abc", None, None, BAD, INVALID, "non_numeric_path"),
        c!("version_unknown", "GET", "/config/versions/{v}", "/config/versions/424242", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("admin_auth_bad_body", "PUT", "/admin-auth", "/admin-auth", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("admin_auth_bad_if_match", "PUT", "/admin-auth", "/admin-auth", Some(BAD_ETAG), Some(r#"{"admin_auth":[]}"#), BAD, INVALID, "malformed_if_match"),
        c!("admin_auth_stale", "PUT", "/admin-auth", "/admin-auth", Some(STALE), Some(r#"{"admin_auth":[]}"#), CONFLICT, VERSION, "stale_if_match"),
        c!("admin_auth_unknown_module", "PUT", "/admin-auth", "/admin-auth", None, Some(r#"{"admin_auth":["definitely-not-a-module"]}"#), BAD, INVALID, "unknown_module"),
        c!("cache_flush_bad_body", "POST", "/auth/cache/flush", "/auth/cache/flush", None, Some("["), BAD, INVALID, "malformed_body"),
        c!("overlay_unknown_section", "DELETE", "/overlay/{section}", "/overlay/nosuch", None, None, BAD, INVALID, "unknown_section"),
        c!("overlay_bad_if_match", "DELETE", "/overlay/{section}", "/overlay/groups", Some(BAD_ETAG), None, BAD, INVALID, "malformed_if_match"),
        c!("overlay_stale", "DELETE", "/overlay/{section}", "/overlay/groups", Some(STALE), None, CONFLICT, VERSION, "stale_if_match"),
        c!("restart_bad_if_match", "POST", "/restart", "/restart", Some(BAD_ETAG), Some(r#"{"confirm":true}"#), BAD, INVALID, "malformed_if_match"),
        c!("restart_stale", "POST", "/restart", "/restart", Some(STALE), Some(r#"{"confirm":true}"#), CONFLICT, VERSION, "stale_if_match"),
        c!("restart_bad_body", "POST", "/restart", "/restart", None, Some(r#"{"confrim":true}"#), BAD, INVALID, "malformed_body"),
        c!("restart_no_supervisor", "POST", "/restart", "/restart", None, None, CONFLICT, TERMINAL, "no_supervisor"),
        c!("restart_not_restartable", "POST", "/restart", "/restart", None, Some(r#"{"confirm":true}"#), CONFLICT, TERMINAL, "not_restartable"),
        // reads with query and path refusals
        c!("audit_bad_cursor", "GET", "/audit", "/audit?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        c!("audit_keys_bad_cursor", "GET", "/audit/keys", "/audit/keys?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        c!("rate_history_bad_cursor", "GET", "/ledger/rate-history", "/ledger/rate-history?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        c!("audit_bad_limit", "GET", "/audit", "/audit?limit=abc", None, None, BAD, INVALID, "invalid_query_value"),
        // An `/audit` cursor bound to other filters than `action=hook`.
        c!("audit_refiltered_cursor", "GET", "/audit", format!("/audit?action=hook&cursor={AUDIT_CURSOR}"), None, None, BAD, INVALID, "cursor_mismatch"),
        c!("audit_keys_bad_limit", "GET", "/audit/keys", "/audit/keys?limit=abc", None, None, BAD, INVALID, "invalid_query_value"),
        c!("audit_keys_foreign_cursor", "GET", "/audit/keys", format!("/audit/keys?cursor={GROUPS_CURSOR}"), None, None, BAD, INVALID, "cursor_mismatch"),
        c!("rate_history_bad_limit", "GET", "/ledger/rate-history", "/ledger/rate-history?limit=abc", None, None, BAD, INVALID, "invalid_query_value"),
        c!("rate_history_foreign_cursor", "GET", "/ledger/rate-history", format!("/ledger/rate-history?cursor={GROUPS_CURSOR}"), None, None, BAD, INVALID, "cursor_mismatch"),
        c!("trust_list_bad_limit", "GET", "/trust", "/trust?limit=abc", None, None, BAD, INVALID, "invalid_query_value"),
        c!("trust_list_bad_cursor", "GET", "/trust", "/trust?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        c!("trust_list_foreign_cursor", "GET", "/trust", format!("/trust?cursor={GROUPS_CURSOR}"), None, None, BAD, INVALID, "cursor_mismatch"),
        c!("kinds_bad_category", "GET", "/kinds", "/kinds?category=maybe", None, None, BAD, INVALID, "invalid_query_value"),
        c!("kinds_bad_cursor", "GET", "/kinds", "/kinds?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        c!("kinds_foreign_cursor", "GET", "/kinds", format!("/kinds?cursor={GROUPS_CURSOR}"), None, None, BAD, INVALID, "cursor_mismatch"),
        c!("instances_bad_limit", "GET", "/kinds/{kind}/instances", "/kinds/core/instances?limit=abc", None, None, BAD, INVALID, "invalid_query_value"),
        c!("instances_bad_cursor", "GET", "/kinds/{kind}/instances", "/kinds/core/instances?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        c!("instances_foreign_cursor", "GET", "/kinds/{kind}/instances", format!("/kinds/core/instances?cursor={GROUPS_CURSOR}"), None, None, BAD, INVALID, "cursor_mismatch"),
        c!("kind_unknown", "GET", "/kinds/{kind}/instances", "/kinds/nosuch/instances", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("instance_unknown", "GET", "/kinds/{kind}/instances/{id}", "/kinds/core/instances/ghost", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("view_unknown", "GET", "/kinds/{kind}/instances/{id}/views/{view}", "/kinds/core/instances/ghost/views/nosuch", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("view_bad_limit", "GET", "/kinds/{kind}/instances/{id}/views/{view}", "/kinds/core/instances/ghost/views/nosuch?limit=abc", None, None, BAD, INVALID, "invalid_query_value"),
        c!("view_bad_cursor", "GET", "/kinds/{kind}/instances/{id}/views/{view}", "/kinds/core/instances/ghost/views/nosuch?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        c!("view_foreign_cursor", "GET", "/kinds/{kind}/instances/{id}/views/{view}", format!("/kinds/core/instances/ghost/views/nosuch?cursor={GROUPS_CURSOR}"), None, None, BAD, INVALID, "cursor_mismatch"),
        c!("usage_bad_window", "GET", "/usage", "/usage?window=soon", None, None, BAD, INVALID, "invalid_query_value"),
        c!("usage_bad_cursor", "GET", "/usage", "/usage?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        c!("usage_bad_limit", "GET", "/usage", "/usage?limit=abc", None, None, BAD, INVALID, "invalid_query_value"),
        c!("usage_foreign_cursor", "GET", "/usage", format!("/usage?cursor={GROUPS_CURSOR}"), None, None, BAD, INVALID, "cursor_mismatch"),
        c!("operation_unknown", "GET", "/operations/{key}", "/operations/no-such-operation", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        // plugins
        c!("plugins_missing_type", "GET", "/plugins", "/plugins", None, None, BAD, INVALID, "missing_required_query"),
        c!("plugins_list_bad_limit", "GET", "/plugins", "/plugins?type=auth&limit=abc", None, None, BAD, INVALID, "invalid_query_value"),
        c!("plugins_list_bad_cursor", "GET", "/plugins", "/plugins?type=auth&cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        // A `/plugins` cursor bound to other filters than `type=hooks`.
        c!("plugins_list_refiltered_cursor", "GET", "/plugins", format!("/plugins?type=hooks&cursor={PLUGINS_CURSOR}"), None, None, BAD, INVALID, "cursor_mismatch"),
        c!("plugins_post_bad_body", "POST", "/plugins", "/plugins", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("plugins_inspect_bad_body", "POST", "/plugins/inspect", "/plugins/inspect", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("plugin_schema_bad_source", "GET", "/plugins/{file}/schema", "/plugins/ghost.tar.gz/schema?source=unknown", None, None, BAD, INVALID, "invalid_query_value"),
        c!("plugin_schema_unknown", "GET", "/plugins/{file}/schema", "/plugins/ghost.tar.gz/schema", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("plugin_schema_guarded_missing", "GET", "/plugins/{file}/schema", "/plugins/ghost.tar.gz/schema?source=installed_archive&expected_archive_sha256=0000000000000000000000000000000000000000000000000000000000000000", None, None, CONFLICT, TERMINAL, "archive_changed"),
        c!("plugin_delete_unknown", "DELETE", "/plugins/{file}", "/plugins/ghost.tar.gz", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("plugin_rollback_bad_body", "POST", "/plugins/rollback", "/plugins/rollback", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("plugin_rollback_bad_if_match", "POST", "/plugins/rollback", "/plugins/rollback", Some(BAD_ETAG), Some(r#"{"file":"p.tar.gz"}"#), BAD, INVALID, "malformed_if_match"),
        c!("plugin_rollback_stale", "POST", "/plugins/rollback", "/plugins/rollback", Some(STALE), Some(r#"{"file":"p.tar.gz"}"#), CONFLICT, VERSION, "stale_if_match"),
        // keys
        c!("keys_list_bad_cursor", "GET", "/keys", "/keys?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        c!("keys_list_bad_limit", "GET", "/keys", "/keys?limit=abc", None, None, BAD, INVALID, "invalid_query_value"),
        c!("keys_list_foreign_cursor", "GET", "/keys", format!("/keys?cursor={GROUPS_CURSOR}"), None, None, BAD, INVALID, "cursor_mismatch"),
        c!("keys_list_bad_enabled", "GET", "/keys", "/keys?enabled=maybe", None, None, BAD, INVALID, "invalid_query_value"),
        c!("mint_bad_body", "POST", "/keys", "/keys", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("mint_overlong_name", "POST", "/keys", "/keys", None, Some(format!(r#"{{"name":"{}"}}"#, "n".repeat(4096)).as_str()), BAD, INVALID, "overlong"),
        c!("mint_reserved_label", "POST", "/keys", "/keys", None, Some(r#"{"name":"k","labels":{"key":"v"}}"#), BAD, INVALID, "invalid_labels"),
        c!("mint_both_expiry_fields", "POST", "/keys", "/keys", None, Some(r#"{"name":"k","expires_in":"1h","expires_at":9999999999}"#), BAD, INVALID, "key_expiry_fields"),
        c!("mint_parent_without_group", "POST", "/keys", "/keys", None, Some(r#"{"name":"k","parent":"team"}"#), BAD, INVALID, "parent_without_group"),
        c!("mint_unknown_parent", "POST", "/keys", "/keys", None, Some(r#"{"name":"k","group":"leaf","parent":"nope"}"#), BAD, INVALID, "invalid_tree"),
        c!("key_get_overlong", "GET", "/keys/{id}", o("/keys/{overlong}"), None, None, BAD, INVALID, "overlong"),
        c!("key_get_unknown", "GET", "/keys/{id}", format!("/keys/{MISSING_KEY}"), None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("key_patch_bad_body", "PATCH", "/keys/{id}", "/keys/{live}", None, Some("{"), BAD, INVALID, "malformed_body"),
        c!("key_patch_bad_if_match", "PATCH", "/keys/{id}", "/keys/{live}", Some(BAD_ETAG), Some("{}"), BAD, INVALID, "malformed_if_match"),
        c!("key_patch_overlong", "PATCH", "/keys/{id}", o("/keys/{overlong}"), None, Some("{}"), BAD, INVALID, "overlong"),
        c!("key_patch_rebind_missing", "PATCH", "/keys/{id}", "/keys/{live}", None, Some(r#"{"group":"nope"}"#), BAD, INVALID, "rebind_target_missing"),
        c!("key_patch_unknown", "PATCH", "/keys/{id}", format!("/keys/{MISSING_KEY}"), None, Some("{}"), MISSING, NOT_FOUND, "unknown_resource"),
        c!("key_patch_revoked", "PATCH", "/keys/{id}", "/keys/{gone}", None, Some(r#"{"enabled":true}"#), CONFLICT, TERMINAL, "key_revoked"),
        c!("key_patch_stale", "PATCH", "/keys/{id}", "/keys/{live}", Some(KEY_STALE), Some("{}"), CONFLICT, VERSION, "stale_if_match"),
        c!("key_delete_bad_if_match", "DELETE", "/keys/{id}", "/keys/{live}", Some(BAD_ETAG), None, BAD, INVALID, "malformed_if_match"),
        c!("key_delete_overlong", "DELETE", "/keys/{id}", o("/keys/{overlong}"), None, None, BAD, INVALID, "overlong"),
        c!("key_delete_unknown", "DELETE", "/keys/{id}", format!("/keys/{MISSING_KEY}"), None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("key_delete_stale", "DELETE", "/keys/{id}", "/keys/{live}", Some(KEY_STALE), None, CONFLICT, VERSION, "stale_if_match"),
        c!("key_usage_overlong", "GET", "/keys/{id}/usage", o("/keys/{overlong}/usage"), None, None, BAD, INVALID, "overlong"),
        c!("key_usage_unknown", "GET", "/keys/{id}/usage", format!("/keys/{MISSING_KEY}/usage"), None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("key_rotate_overlong", "POST", "/keys/{id}/rotate", o("/keys/{overlong}/rotate"), None, None, BAD, INVALID, "overlong"),
        c!("key_rotate_unknown", "POST", "/keys/{id}/rotate", format!("/keys/{MISSING_KEY}/rotate"), None, None, MISSING, NOT_FOUND, "unknown_resource"),
        // a malformed `Idempotency-Key` is refused before the mint or the rotation looks at anything else
        Case { idempotency_key: Some(MALFORMED_IDEMPOTENCY_KEY), ..c!("mint_malformed_idempotency_key", "POST", "/keys", "/keys", None, Some(r#"{"name":"k"}"#), BAD, INVALID, "malformed_idempotency_key") },
        Case { idempotency_key: Some(MALFORMED_IDEMPOTENCY_KEY), ..c!("key_rotate_malformed_idempotency_key", "POST", "/keys/{id}/rotate", "/keys/{live}/rotate", None, None, BAD, INVALID, "malformed_idempotency_key") },
        c!("key_revoke_overlong", "POST", "/keys/{id}/revoke", o("/keys/{overlong}/revoke"), None, None, BAD, INVALID, "overlong"),
        c!("key_revoke_unknown", "POST", "/keys/{id}/revoke", format!("/keys/{MISSING_KEY}/revoke"), None, None, MISSING, NOT_FOUND, "unknown_resource"),
        c!("attach_delete_bad_target", "DELETE", "/hooks/{name}/attachments/{target}", "/hooks/ghost/attachments/pools.", None, None, BAD, INVALID, "malformed_body"),
        c!("hooks_put_unknown", "PUT", "/hooks/{name}", "/hooks/ghost", None, Some(r#"{"config":{"kind":"tap","module":"test-hook"}}"#), MISSING, NOT_FOUND, "unknown_resource"),
        // a plane member's approval (no member of any plane was sighted on this root)
        c!("approve_bad_body", "POST", "/{term}/{name}/approve", "/agents/billing/approve", None, Some("{}"), BAD, INVALID, "malformed_body"),
        c!("approve_unknown", "POST", "/{term}/{name}/approve", "/agents/billing/approve", None, Some(r#"{"fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#), MISSING, NOT_FOUND, "unknown_resource"),
        // configuration documents (the operator's definition is file policy)
        c!("admin_auth_lockout", "PUT", "/admin-auth", "/admin-auth", None, Some(r#"{"admin_auth":["keys"]}"#), CONFLICT, TERMINAL, "lockout_self"),
        c!("apply_invalid_config", "POST", "/config/apply", "/config/apply", None, Some(r#"{"config":{"not_a_config_key":true,"providers":{},"store":{store},"plugins":{plugins}},"providers":{}}"#), BAD, INVALID, "invalid_config"),
        c!("apply_operator_file_policy", "POST", "/config/apply", "/config/apply", None, Some(r#"{"config":{document-without-operator},"providers":{}}"#), CONFLICT, TERMINAL, "operator_file_policy"),
        c!("validate_operator_file_policy", "POST", "/config/validate", "/config/validate", None, Some(r#"{"config":{document-without-operator},"providers":{}}"#), CONFLICT, TERMINAL, "operator_file_policy"),
        c!("settings_operator_file_policy", "PUT", "/config/settings", "/config/settings", None, Some(r#"{"document_patch":{"set":{"/plugins/dir":"/srv/elsewhere"}}}"#), CONFLICT, TERMINAL, "operator_file_policy"),
        c!("tree_bad_view", "GET", "/config/tree", "/config/tree?view=bogus", None, None, BAD, INVALID, "invalid_query_value"),
        c!("tree_unknown_section", "GET", "/config/tree", "/config/tree?section=no_such_section", None, None, MISSING, NOT_FOUND, "unknown_resource"),
        // kinds reads
        c!("instances_bad_query", "GET", "/kinds/{kind}/instances", "/kinds/core/instances?bogus=1", None, None, BAD, INVALID, "invalid_query_value"),
        c!("instances_bad_cursor", "GET", "/kinds/{kind}/instances", "/kinds/core/instances?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        c!("view_bad_query", "GET", "/kinds/{kind}/instances/{id}/views/{view}", "/kinds/core/instances/ghost/views/nosuch?from_ms=x", None, None, BAD, INVALID, "invalid_query_value"),
        c!("view_bad_cursor", "GET", "/kinds/{kind}/instances/{id}/views/{view}", "/kinds/core/instances/ghost/views/nosuch?cursor=%21%21", None, None, BAD, INVALID, "malformed_cursor"),
        // plugin archives by name
        c!("plugin_install_bad_name", "POST", "/plugins", "/plugins", None, Some(r#"{"file":"bad.txt","tarball_b64":""}"#), BAD, INVALID, "invalid_filename"),
        c!("plugin_install_not_loadable", "POST", "/plugins", "/plugins", None, Some(r#"{"file":"x.tar.gz","tarball_b64":"Z2FyYmFnZQ=="}"#), BAD, INVALID, "not_loadable"),
        c!("plugin_rollback_bad_name", "POST", "/plugins/rollback", "/plugins/rollback", None, Some(r#"{"file":"bad.txt"}"#), BAD, INVALID, "invalid_filename"),
        c!("plugin_rollback_unknown", "POST", "/plugins/rollback", "/plugins/rollback", None, Some(r#"{"file":"nope.tar.gz"}"#), MISSING, NOT_FOUND, "unknown_resource"),
        c!("plugin_rollback_archive_changed", "POST", "/plugins/rollback", "/plugins/rollback", None, Some(r#"{"file":"ghost.tar.gz","expected_archive_sha256":"0000000000000000000000000000000000000000000000000000000000000000"}"#), CONFLICT, TERMINAL, "archive_changed"),
        c!("plugin_delete_bad_name", "DELETE", "/plugins/{file}", "/plugins/bad.txt", None, None, BAD, INVALID, "invalid_filename"),
        c!("plugin_delete_bad_sha", "DELETE", "/plugins/{file}", "/plugins/ghost.tar.gz?expected_archive_sha256=zz", None, None, BAD, INVALID, "invalid_query_value"),
        c!("plugin_delete_archive_changed", "DELETE", "/plugins/{file}", "/plugins/ghost.tar.gz?expected_archive_sha256=0000000000000000000000000000000000000000000000000000000000000000", None, None, CONFLICT, TERMINAL, "archive_changed"),
        c!("plugin_schema_bad_name", "GET", "/plugins/{file}/schema", "/plugins/bad.txt/schema?source=installed_archive", None, None, BAD, INVALID, "invalid_filename"),
    ];
    cases.extend([
        on(
            EPHEMERAL,
            c!(
                "reload_no_disk",
                "POST",
                "/config/reload",
                "/config/reload",
                None,
                None,
                BAD,
                INVALID,
                "no_disk_base"
            ),
        ),
        on(
            EPHEMERAL,
            c!(
                "settings_no_disk",
                "PUT",
                "/config/settings",
                "/config/settings",
                None,
                Some("{}"),
                BAD,
                INVALID,
                "no_disk_base"
            ),
        ),
        on(
            BROKEN_DISK,
            c!(
                "reload_unreadable",
                "POST",
                "/config/reload",
                "/config/reload",
                None,
                None,
                BAD,
                INVALID,
                "invalid_config"
            ),
        ),
        on(
            BROKEN_DISK,
            c!(
                "settings_unreadable",
                "PUT",
                "/config/settings",
                "/config/settings",
                None,
                Some("{}"),
                BAD,
                INVALID,
                "invalid_config"
            ),
        ),
        on(
            BROKEN_DISK,
            c!(
                "rollback_unreadable",
                "POST",
                "/config/rollback",
                "/config/rollback",
                None,
                Some(r#"{"version":0}"#),
                BAD,
                INVALID,
                "invalid_config"
            ),
        ),
        on(
            BROKEN_DISK,
            c!(
                "plugins_reload_unreadable",
                "POST",
                "/plugins/reload",
                "/plugins/reload",
                None,
                None,
                BAD,
                INVALID,
                "invalid_config"
            ),
        ),
        on(
            NO_OVERLAY,
            c!(
                "plugin_rollback_no_overlay",
                "POST",
                "/plugins/rollback",
                "/plugins/rollback",
                None,
                Some(r#"{"file":"p.tar.gz"}"#),
                BAD,
                INVALID,
                "no_disk_base"
            ),
        ),
        on(
            NO_SIGNER,
            c!(
                "mint_no_signing_key",
                "POST",
                "/keys",
                "/keys",
                None,
                Some(r#"{"name":"k"}"#),
                CONFLICT,
                TERMINAL,
                "no_signing_key"
            ),
        ),
        on(
            NO_GOVERNANCE,
            c!(
                "mint_governance_off",
                "POST",
                "/keys",
                "/keys",
                None,
                Some(r#"{"name":"k"}"#),
                CONFLICT,
                TERMINAL,
                "governance_off"
            ),
        ),
        on(
            NO_GOVERNANCE,
            c!(
                "key_get_governance_off",
                "GET",
                "/keys/{id}",
                format!("/keys/{MISSING_KEY}"),
                None,
                None,
                MISSING,
                NOT_FOUND,
                "governance_off"
            ),
        ),
        on(
            NO_GOVERNANCE,
            c!(
                "key_patch_governance_off",
                "PATCH",
                "/keys/{id}",
                format!("/keys/{MISSING_KEY}"),
                None,
                Some("{}"),
                CONFLICT,
                TERMINAL,
                "governance_off"
            ),
        ),
        on(
            NO_GOVERNANCE,
            c!(
                "key_delete_governance_off",
                "DELETE",
                "/keys/{id}",
                format!("/keys/{MISSING_KEY}"),
                None,
                None,
                CONFLICT,
                TERMINAL,
                "governance_off"
            ),
        ),
        on(
            NO_GOVERNANCE,
            c!(
                "key_revoke_governance_off",
                "POST",
                "/keys/{id}/revoke",
                format!("/keys/{MISSING_KEY}/revoke"),
                None,
                None,
                CONFLICT,
                TERMINAL,
                "governance_off"
            ),
        ),
        on(
            NO_GOVERNANCE,
            c!(
                "key_rotate_governance_off",
                "POST",
                "/keys/{id}/rotate",
                format!("/keys/{MISSING_KEY}/rotate"),
                None,
                None,
                CONFLICT,
                TERMINAL,
                "governance_off"
            ),
        ),
        on(
            NO_GOVERNANCE,
            c!(
                "key_usage_governance_off",
                "GET",
                "/keys/{id}/usage",
                format!("/keys/{MISSING_KEY}/usage"),
                None,
                None,
                MISSING,
                NOT_FOUND,
                "governance_off"
            ),
        ),
    ]);
    cases
}

/// The fixture writes every surface batch starts from; returns the ids of `live` and `gone`.
async fn surface_fixture(s: &Served) -> (String, String) {
    s.must(
        "POST",
        "/groups",
        r#"{"name":"og","config":{"parent":"team"}}"#,
    )
    .await;
    s.must(
        "POST",
        "/groups",
        r#"{"name":"og-child","config":{"parent":"og"}}"#,
    )
    .await;
    s.must(
        "POST",
        "/groups",
        r#"{"name":"bound","config":{"parent":"team"}}"#,
    )
    .await;
    s.must("POST", "/keys", r#"{"name":"bound-key","group":"bound"}"#)
        .await;
    let id = |body: json::Value| {
        body["id"]
            .as_str()
            .unwrap_or_else(|| panic!("a minted key states its id: {body}"))
            .to_string()
    };
    let live = id(s.must("POST", "/keys", r#"{"name":"live"}"#).await);
    let gone = id(s.must("POST", "/keys", r#"{"name":"gone"}"#).await);
    s.must("POST", &format!("/keys/{gone}/revoke"), "{}").await;
    (live, gone)
}

/// The mutation budget class of one case (reads spend none): the class the admin gate charges,
/// a verb's declared class included (no plane is seated on these roots).
fn class_of(case: &Case) -> Option<busbar_kernel::ratelimit::MutationClass> {
    busbar_core_admin::install();
    (case.method != "GET").then(|| {
        busbar_kernel::ratelimit::classify_admin_mutation(
            &[],
            case.method,
            &format!("{ADMIN_PREFIX}{}", case.template),
        )
    })
}

/// Cut `cases` into batches that stay inside one root's mutation budget, leaving room for the
/// fixture's own writes (seven CRUD mutations); a case of another root shape opens a batch.
fn batches(cases: &[Case]) -> Vec<Vec<Case>> {
    use busbar_kernel::ratelimit::MutationClass;
    let room = |class: MutationClass| match class {
        MutationClass::Crud => class.limit() - 10,
        other => other.limit() - 1,
    };
    let mut out: Vec<Vec<Case>> = Vec::new();
    let mut spent: BTreeMap<&'static str, u32> = BTreeMap::new();
    for case in cases {
        let class = class_of(case);
        let full = class.is_some_and(|k| spent.get(k.label()).copied().unwrap_or(0) >= room(k));
        let other_root = out
            .last()
            .and_then(|batch| batch.first())
            .is_some_and(|first| first.shape != case.shape);
        if out.is_empty() || full || other_root {
            out.push(Vec::new());
            spent.clear();
        }
        if let Some(k) = class {
            *spent.entry(k.label()).or_default() += 1;
        }
        out.last_mut().expect("a batch is open").push(case.clone());
    }
    out
}

/// The child's side of a surface census: run batch `index` and print one line per answer.
async fn run_surface_batch(index: usize) {
    let all = batches(&surface_cases());
    let batch = &all[index];
    let shape = batch.first().expect("a batch holds a case").shape;
    let s = serve(&format!("p095-42-surface-{index}"), shape).await;
    // Only the default root takes the fixture's writes: the other shapes have no disk base, no
    // readable files, no key store or no signing key for them, and their cases need none.
    let (live, gone) = if shape == BASE {
        surface_fixture(&s).await
    } else {
        (String::new(), String::new())
    };
    if index == 0 {
        let served = s.call("GET", "/openapi.json", None, None).await;
        assert_eq!(served.status, 200, "the root serves its document");
        assert_eq!(
            served.text,
            busbar_core_admin::v1::json::openapi_document(),
            "the served document is the one this build publishes"
        );
    }
    for case in batch {
        let path = case.path.replace("{live}", &live).replace("{gone}", &gone);
        let body = case.body.as_deref().map(|body| s.filled(body));
        let line = match s
            .try_call_keyed(
                case.method,
                &path,
                case.if_match,
                case.idempotency_key,
                body.as_deref(),
            )
            .await
        {
            Ok(answer) => json::json!({
                "label": case.label,
                "status": answer.status,
                "code": answer.code(),
                "reason": answer.reason(),
                "text": answer.text,
            }),
            Err(error) => json::json!({ "label": case.label, "status": 0, "text": error }),
        };
        println!("{OBS}{line}");
    }
    s.finish();
    println!("{DONE}{index}");
}

/// Every case of the surface, answered by fresh actual roots, keyed by label.
fn surface_answers(var: &str) -> BTreeMap<String, json::Value> {
    let count = batches(&surface_cases()).len();
    let values: Vec<String> = (0..count).map(|i| i.to_string()).collect();
    run_children(var, &values, std::time::Duration::from_secs(180))
        .into_iter()
        .map(|o| {
            (
                o["label"].as_str().expect("a labelled answer").to_string(),
                o,
            )
        })
        .collect()
}

fn method_tag(method: &str) -> MethodTag {
    MethodTag::from_op_key(&method.to_ascii_lowercase()).expect("an operation method")
}

/// Whether `declared` holds the answer: its status and code are the kind's, its reason the
/// condition's.
fn declares(declared: &[DocErr], status: u16, code: Option<&str>, reason: Option<&str>) -> bool {
    declared.iter().any(|d| {
        d.kind.status() == status && Some(d.kind.code()) == code && Some(d.cond.reason()) == reason
    })
}

/// The served document's statuses for one operation.
fn documented_statuses(doc: &json::Value, method: &str, template: &str) -> BTreeSet<String> {
    doc["paths"][format!("{ADMIN_PREFIX}{template}").as_str()][method.to_ascii_lowercase().as_str()]
        ["responses"]
        .as_object()
        .map(|r| r.iter().map(|(status, _)| status.to_owned()).collect())
        .unwrap_or_default()
}

fn served_document() -> json::Value {
    crate::install_admin_openapi();
    json::parse_value(busbar_core_admin::v1::json::openapi_document().as_bytes())
        .expect("the served administrative document parses")
}

#[tokio::test]
async fn every_admin_error_surface_answers_its_declared_status() {
    const VAR: &str = "BUSBAR_P095_42_STATUS_BATCH";
    if let Ok(index) = std::env::var(VAR) {
        run_surface_batch(index.parse().expect("a batch index")).await;
        return;
    }
    let answers = surface_answers(VAR);
    let doc = served_document();
    let mut failures = Vec::new();
    for case in surface_cases() {
        let Some(answer) = answers.get(case.label) else {
            failures.push(format!("{}: no answer", case.label));
            continue;
        };
        let status = answer["status"].as_u64().unwrap_or_default() as u16;
        let code = answer["code"].as_str();
        let reason = answer["reason"].as_str();
        if (status, code, reason) != (case.status, Some(case.code), Some(case.reason)) {
            failures.push(format!(
                "{} {} {}: expected {} {} {}, answered {status} {code:?} {reason:?}: {}",
                case.label,
                case.method,
                case.path,
                case.status,
                case.code,
                case.reason,
                answer["text"]
            ));
            continue;
        }
        let declared = declared_errors(method_tag(case.method), case.template);
        if !declares(declared, status, code, reason) {
            failures.push(format!(
                "{} {} {}: answered {status} {code:?} {reason:?}, which the operation does not \
                 declare ({declared:?})",
                case.label, case.method, case.template
            ));
        }
        if !documented_statuses(&doc, case.method, case.template).contains(&status.to_string()) {
            failures.push(format!(
                "{} {} {}: answered {status}, which the served document does not list",
                case.label, case.method, case.template
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "admin error answers off their declared status:\n  {}",
        failures.join("\n  ")
    );
}

/// The declared responses no case of [`surface_cases`] reaches, each with what reaching it needs.
/// An entry here that the operation no longer declares fails the census, so the list cannot rot.
const UNREACHED: &[(&str, &str, &str, &str)] = &[
    (
        "POST",
        "/hooks",
        "hook_no_ack",
        "a hook write whose candidate configuration the build refuses at an instance open; no hook image of this build refuses its own open, and the unit test service_tests hook_candidate_refusal covers the mapping",
    ),
    (
        "POST",
        "/hooks",
        "config_candidate_refused",
        "a hook write whose candidate configuration the build refuses at another instance open or at validation; the served fixtures build every candidate clean, and the unit test service_tests hook_candidate_refusal covers the mapping",
    ),
    (
        "PUT",
        "/hooks/{name}",
        "hook_no_ack",
        "a hook write whose candidate configuration the build refuses at an instance open; no hook image of this build refuses its own open, and the unit test service_tests hook_candidate_refusal covers the mapping",
    ),
    (
        "PUT",
        "/hooks/{name}",
        "config_candidate_refused",
        "a hook write whose candidate configuration the build refuses at another instance open or at validation; the served fixtures build every candidate clean, and the unit test service_tests hook_candidate_refusal covers the mapping",
    ),
    (
        "DELETE",
        "/hooks/{name}",
        "config_candidate_refused",
        "a hook write whose candidate configuration the build refuses at another instance open or at validation; the served fixtures build every candidate clean, and the unit test service_tests hook_candidate_refusal covers the mapping",
    ),
    (
        "PATCH",
        "/hooks/{name}/settings",
        "config_candidate_refused",
        "a hook write whose candidate configuration the build refuses at another instance open or at validation; the served fixtures build every candidate clean, and the unit test service_tests hook_candidate_refusal covers the mapping",
    ),
    (
        "POST",
        "/plugins/reload",
        "plugin_rejected",
        "a reload whose configuration files read clean and whose rebuild an admitted plugin then \
         refuses in its own words (an instance open it answers with a refusal); no fixture image \
         of this build refuses its own open",
    ),
    (
        "PATCH",
        "/hooks/{name}/settings",
        "hook_no_ack",
        "a hook that does not acknowledge a settings push; a settings PATCH commits without \
         pushing to the hook, so no hook image is asked",
    ),
    (
        "POST",
        "/hooks",
        "hook_no_ack",
        "a created hook whose own open the candidate generation's rebuild refuses; no fixture hook \
         image of this build refuses its own open",
    ),
    (
        "PUT",
        "/hooks/{name}",
        "hook_no_ack",
        "a replaced hook whose own open the candidate generation's rebuild refuses; no fixture \
         hook image of this build refuses its own open",
    ),
    (
        "POST",
        "/hooks",
        "config_candidate_refused",
        "a hook write whose candidate generation fails to open ANOTHER serving hook; no fixture \
         hook image of this build refuses its own open",
    ),
    (
        "PUT",
        "/hooks/{name}",
        "config_candidate_refused",
        "a hook write whose candidate generation fails to open ANOTHER serving hook; no fixture \
         hook image of this build refuses its own open",
    ),
    (
        "DELETE",
        "/hooks/{name}",
        "config_candidate_refused",
        "a hook delete whose candidate generation fails to open a remaining serving hook; no \
         fixture hook image of this build refuses its own open",
    ),
    (
        "PATCH",
        "/hooks/{name}/settings",
        "config_candidate_refused",
        "a settings PATCH whose candidate generation fails to open a serving hook; no fixture \
         hook image of this build refuses its own open",
    ),
    (
        "PATCH",
        "/hooks/{name}/settings",
        "settings_push",
        "another configuration commit landing between the PATCH's read and its transaction: a \
         race no single request makes",
    ),
    (
        "POST",
        "/{term}/{name}/approve",
        "invalid_config",
        "a sighted plane member whose configuration refuses its approval; no plane is seated on \
         these roots, so no member is sighted",
    ),
    (
        "POST",
        "/{term}/{name}/approve",
        "plugin_rejected",
        "a seated plane refusing a member approval in its own words; no plane is seated on these \
         roots",
    ),
    (
        "PUT",
        "/config/settings",
        "unknown_resource",
        "an `instance_edit` naming no instance, sent with the current strong ETag and an \
         `Idempotency-Key`; the census sends neither header",
    ),
    (
        "PUT",
        "/config/settings",
        "restart_unreachable",
        "a restart-only change over an overlay Store that reports ephemeral durability; these \
         roots keep their overlay in the durable actual Store",
    ),
    (
        "PUT",
        "/config/settings",
        "trust_ceiling_raise",
        "a document patch raising a non-operator identity provider's `max_admin_scope`, which \
         needs a second admitted auth image and a reload first; these roots admit the operator \
         alone",
    ),
    (
        "DELETE",
        "/overlay/{section}",
        "no_disk_base",
        "a section reset on a root without config files whose overlay holds the section; an \
         empty overlay answers before the disk check, and these roots seed none",
    ),
    (
        "DELETE",
        "/overlay/{section}",
        "invalid_config",
        "a section reset over config files that no longer read, with the section held in the \
         overlay; these roots seed no overlay section",
    ),
    (
        "DELETE",
        "/overlay/{section}",
        "still_referenced",
        "an identity-providers reset while the base file's `auth.chain` names a provider only the \
         overlay defines; these roots define none in the overlay",
    ),
    (
        "POST",
        "/keys",
        "idempotency_in_flight",
        "a mint sent while another with the same `Idempotency-Key` is in flight: a race, and the \
         census sends no such header",
    ),
    (
        "POST",
        "/keys/{id}/rotate",
        "idempotency_in_flight",
        "a rotate sent while another with the same `Idempotency-Key` is in flight: a race, and the \
         census sends no such header",
    ),
    (
        "POST",
        "/keys",
        "at_key_cap",
        "a mint into a group at `limits.max_keys_per_principal`; these roots keep the default cap",
    ),
    (
        "PATCH",
        "/keys/{id}",
        "at_key_cap",
        "a rebind into a group at `limits.max_keys_per_principal`; these roots keep the default cap",
    ),
    (
        "POST",
        "/keys",
        "base_defined",
        "a mint auto-provisioning a group the base file defines; a base group is always in the \
         cost tree, so the mint binds to it and the provision refusal is never reached",
    ),
    (
        "POST",
        "/keys/{id}/rotate",
        "key_expiry_fields",
        "a rotate of a key whose binding the mint policy in force refuses (a key minted before \
         the policy); rotate reads no body, and these roots set no mint policy",
    ),
    (
        "GET",
        "/keys/{id}/usage",
        "unpriced",
        "recorded usage of a class the rate card in force does not price; these roots carry no \
         rate card and record no usage",
    ),
    (
        "GET",
        "/usage",
        "unpriced",
        "a metering row of a class the rate card in force does not price; these roots carry no \
         rate card and record no usage",
    ),
    (
        "GET",
        "/groups/{name}/usage",
        "unpriced",
        "recorded usage of a limited group in a class the rate card in force does not price; \
         these roots carry no rate card and record no usage",
    ),
    (
        "POST",
        "/plugins",
        "untrusted_upload",
        "an upload of an unsigned archive of a real plugin image, which the trust policy refuses; \
         the census bodies carry no archive",
    ),
    (
        "POST",
        "/plugins",
        "name_collision",
        "an upload of the installed Store archive under another file name; the census bodies \
         carry no archive",
    ),
    (
        "POST",
        "/plugins/rollback",
        "not_loadable",
        "a rollback to an unsigned archive staged in the plugins directory; these roots stage \
         only the signed Store",
    ),
    (
        "GET",
        "/plugins/{file}/schema",
        "not_loadable",
        "a schema read of an archive in the plugins directory that does not unpack; these roots \
         stage only the signed Store",
    ),
    (
        "POST",
        "/hooks",
        "base_defined",
        "a hook defined (in the base file, or over the API) on an admitted `kind: hook` image; \
         these roots admit no hook image, and a hook naming none is refused at boot and at \
         registration",
    ),
    (
        "POST",
        "/hooks",
        "grant_change",
        "a hook defined (in the base file, or over the API) on an admitted `kind: hook` image; \
         these roots admit no hook image, and a hook naming none is refused at boot and at \
         registration",
    ),
    (
        "PUT",
        "/hooks/{name}",
        "base_defined",
        "a hook defined (in the base file, or over the API) on an admitted `kind: hook` image; \
         these roots admit no hook image, and a hook naming none is refused at boot and at \
         registration",
    ),
    (
        "PUT",
        "/hooks/{name}",
        "grant_change",
        "a hook defined (in the base file, or over the API) on an admitted `kind: hook` image; \
         these roots admit no hook image, and a hook naming none is refused at boot and at \
         registration",
    ),
    (
        "DELETE",
        "/hooks/{name}",
        "base_defined",
        "a hook defined (in the base file, or over the API) on an admitted `kind: hook` image; \
         these roots admit no hook image, and a hook naming none is refused at boot and at \
         registration",
    ),
    (
        "PATCH",
        "/hooks/{name}/settings",
        "base_defined",
        "a hook defined (in the base file, or over the API) on an admitted `kind: hook` image; \
         these roots admit no hook image, and a hook naming none is refused at boot and at \
         registration",
    ),
    (
        "PUT",
        "/hooks/{name}/attachments/{target}",
        "base_defined",
        "a hook defined (in the base file, or over the API) on an admitted `kind: hook` image; \
         these roots admit no hook image, and a hook naming none is refused at boot and at \
         registration",
    ),
    (
        "PUT",
        "/hooks/{name}/attachments/{target}",
        "invalid_config",
        "a hook defined (in the base file, or over the API) on an admitted `kind: hook` image; \
         these roots admit no hook image, and a hook naming none is refused at boot and at \
         registration",
    ),
    (
        "DELETE",
        "/hooks/{name}/attachments/{target}",
        "base_defined",
        "a hook defined (in the base file, or over the API) on an admitted `kind: hook` image; \
         these roots admit no hook image, and a hook naming none is refused at boot and at \
         registration",
    ),
    (
        "DELETE",
        "/hooks/{name}/attachments/{target}",
        "invalid_config",
        "a hook defined (in the base file, or over the API) on an admitted `kind: hook` image; \
         these roots admit no hook image, and a hook naming none is refused at boot and at \
         registration",
    ),
];

#[tokio::test]
async fn admin_error_surface_witnesses_every_declared_response() {
    const VAR: &str = "BUSBAR_P095_42_WITNESS_BATCH";
    if let Ok(index) = std::env::var(VAR) {
        run_surface_batch(index.parse().expect("a batch index")).await;
        return;
    }
    let answers = surface_answers(VAR);
    let doc = served_document();
    let cases = surface_cases();
    let mut witnessed: BTreeSet<(String, String, String)> = BTreeSet::new();
    for case in &cases {
        let answer = answers
            .get(case.label)
            .unwrap_or_else(|| panic!("{}: no answer", case.label));
        let status = answer["status"].as_u64().unwrap_or_default() as u16;
        let declared = declared_errors(method_tag(case.method), case.template);
        for d in declared {
            if d.kind.status() == status
                && Some(d.kind.code()) == answer["code"].as_str()
                && Some(d.cond.reason()) == answer["reason"].as_str()
            {
                witnessed.insert((
                    case.method.to_string(),
                    case.template.to_string(),
                    d.cond.reason().to_string(),
                ));
            }
        }
    }
    let unreached: BTreeSet<(String, String, String)> = UNREACHED
        .iter()
        .map(|(m, t, r, _why)| (m.to_string(), t.to_string(), r.to_string()))
        .collect();
    let mut declared_all: BTreeSet<(String, String, String)> = BTreeSet::new();
    let mut missing = Vec::new();
    for (path, item) in doc["paths"].as_object().expect("the document's paths") {
        let template = path.strip_prefix(ADMIN_PREFIX).unwrap_or(path);
        for (key, _) in item.as_object().expect("a path item") {
            let Some(tag) = MethodTag::from_op_key(key) else {
                continue;
            };
            let method = key.to_ascii_uppercase();
            for d in declared_errors(tag, template) {
                let entry = (
                    method.clone(),
                    template.to_string(),
                    d.cond.reason().to_string(),
                );
                declared_all.insert(entry.clone());
                if !witnessed.contains(&entry) && !unreached.contains(&entry) {
                    missing.push(format!(
                        "{method} {template}: {} {} ({})",
                        d.kind.status(),
                        d.kind.code(),
                        d.cond.reason()
                    ));
                }
            }
        }
    }
    let stale: Vec<_> = unreached.difference(&declared_all).collect();
    assert!(
        stale.is_empty(),
        "UNREACHED names responses the served document does not declare: {stale:?}"
    );
    let both: Vec<_> = unreached.intersection(&witnessed).collect();
    assert!(
        both.is_empty(),
        "UNREACHED names responses a case now reaches; drop them from the list: {both:?}"
    );
    assert!(
        witnessed.len() >= 100,
        "only {} declared responses witnessed: the census lost its cases",
        witnessed.len()
    );
    assert!(
        missing.is_empty(),
        "declared admin responses no served case reaches ({} of {}):\n  {}",
        missing.len(),
        declared_all.len(),
        missing.join("\n  ")
    );
}

// ---------------------------------------------------------------------------------------------
// The keys verbs' error bytes.
// ---------------------------------------------------------------------------------------------

/// The keys cases of one fixture: (label, method, path, if_match, body, status, code, reason).
type KeysCase = (
    &'static str,
    &'static str,
    String,
    Option<&'static str>,
    Option<&'static str>,
    u16,
    &'static str,
    &'static str,
);

fn keys_cases(no_signer: bool) -> Vec<KeysCase> {
    if no_signer {
        return vec![(
            "mint_no_signing_key",
            "POST",
            "/keys".into(),
            None,
            Some(r#"{"name":"k"}"#),
            CONFLICT,
            TERMINAL,
            "no_signing_key",
        )];
    }
    let overlong = format!("/keys/vk_{}", "a".repeat(200));
    let missing = format!("/keys/{MISSING_KEY}");
    vec![
        (
            "list_bad_cursor",
            "GET",
            "/keys?cursor=%21%21".into(),
            None,
            None,
            BAD,
            INVALID,
            "malformed_cursor",
        ),
        (
            "list_bad_enabled",
            "GET",
            "/keys?enabled=maybe".into(),
            None,
            None,
            BAD,
            INVALID,
            "invalid_query_value",
        ),
        (
            "mint_bad_json",
            "POST",
            "/keys".into(),
            None,
            Some("{"),
            BAD,
            INVALID,
            "malformed_body",
        ),
        (
            "mint_reserved_label",
            "POST",
            "/keys".into(),
            None,
            Some(r#"{"name":"k","labels":{"key":"v"}}"#),
            BAD,
            INVALID,
            "invalid_labels",
        ),
        (
            "mint_both_expiry_fields",
            "POST",
            "/keys".into(),
            None,
            Some(r#"{"name":"k","expires_in":"1h","expires_at":9999999999}"#),
            BAD,
            INVALID,
            "key_expiry_fields",
        ),
        (
            "mint_parent_without_group",
            "POST",
            "/keys".into(),
            None,
            Some(r#"{"name":"k","parent":"team"}"#),
            BAD,
            INVALID,
            "parent_without_group",
        ),
        (
            "read_overlong_id",
            "GET",
            overlong.clone(),
            None,
            None,
            BAD,
            INVALID,
            "overlong",
        ),
        (
            "read_unknown",
            "GET",
            missing.clone(),
            None,
            None,
            MISSING,
            NOT_FOUND,
            "unknown_resource",
        ),
        (
            "patch_overlong_id",
            "PATCH",
            overlong.clone(),
            None,
            Some("{}"),
            BAD,
            INVALID,
            "overlong",
        ),
        (
            "patch_malformed_if_match",
            "PATCH",
            missing.clone(),
            Some(BAD_ETAG),
            Some("{}"),
            BAD,
            INVALID,
            "malformed_if_match",
        ),
        (
            "patch_bad_json",
            "PATCH",
            missing.clone(),
            None,
            Some("{"),
            BAD,
            INVALID,
            "malformed_body",
        ),
        (
            "patch_unknown",
            "PATCH",
            missing.clone(),
            None,
            Some("{}"),
            MISSING,
            NOT_FOUND,
            "unknown_resource",
        ),
        (
            "delete_overlong_id",
            "DELETE",
            overlong.clone(),
            None,
            None,
            BAD,
            INVALID,
            "overlong",
        ),
        (
            "delete_malformed_if_match",
            "DELETE",
            missing.clone(),
            Some(BAD_ETAG),
            None,
            BAD,
            INVALID,
            "malformed_if_match",
        ),
        (
            "delete_unknown",
            "DELETE",
            missing.clone(),
            None,
            None,
            MISSING,
            NOT_FOUND,
            "unknown_resource",
        ),
        (
            "usage_overlong_id",
            "GET",
            format!("{overlong}/usage"),
            None,
            None,
            BAD,
            INVALID,
            "overlong",
        ),
        (
            "usage_unknown",
            "GET",
            format!("{missing}/usage"),
            None,
            None,
            MISSING,
            NOT_FOUND,
            "unknown_resource",
        ),
        (
            "rotate_overlong_id",
            "POST",
            format!("{overlong}/rotate"),
            None,
            None,
            BAD,
            INVALID,
            "overlong",
        ),
        (
            "rotate_unknown",
            "POST",
            format!("{missing}/rotate"),
            None,
            None,
            MISSING,
            NOT_FOUND,
            "unknown_resource",
        ),
        (
            "revoke_overlong_id",
            "POST",
            format!("{overlong}/revoke"),
            None,
            None,
            BAD,
            INVALID,
            "overlong",
        ),
        (
            "revoke_unknown",
            "POST",
            format!("{missing}/revoke"),
            None,
            None,
            MISSING,
            NOT_FOUND,
            "unknown_resource",
        ),
    ]
}

/// The frozen envelope rebuilt from its own parsed fields: equal bytes prove the key order, the
/// absence of whitespace and that nothing else rides in the body.
fn frozen_bytes(body: &json::Value) -> String {
    let e = &body["error"];
    format!(
        r#"{{"code":{},"error":{{"code":{},"details":{},"message":{},"reason":{},"request_id":{},"retryable":{}}}}}"#,
        body["code"],
        e["code"],
        e["details"],
        e["message"],
        e["reason"],
        e["request_id"],
        e["retryable"]
    )
}

#[tokio::test]
async fn keys_error_surface_is_byte_stable() {
    const VAR: &str = "BUSBAR_P095_42_KEYS_FIXTURE";
    if let Ok(fixture) = std::env::var(VAR) {
        let no_signer = fixture == "no-signer";
        let s = serve(
            &format!("p095-42-keys-{fixture}"),
            Shape {
                no_signer,
                ..Shape::default()
            },
        )
        .await;
        s.must(
            "POST",
            "/groups",
            r#"{"name":"leaf","config":{"parent":"team"}}"#,
        )
        .await;
        for (label, method, path, if_match, body, status, code, reason) in keys_cases(no_signer) {
            let first = s.call(method, &path, if_match, body).await;
            let again = s.call(method, &path, if_match, body).await;
            assert_eq!(
                (first.status, first.code(), first.reason()),
                (status, Some(code), Some(reason)),
                "{label}: {}",
                first.text
            );
            assert_eq!(
                first.content_type,
                busbar_contract::protocol::APPLICATION_JSON,
                "{label}: the error's content type"
            );
            assert_eq!(
                first.text,
                frozen_bytes(&first.body),
                "{label}: the body is exactly the frozen envelope"
            );
            assert_eq!(
                first.body["error"]["request_id"], first.request_id,
                "{label}: the body's request id is the X-Request-Id the answer carries"
            );
            assert_ne!(
                first.request_id, again.request_id,
                "{label}: two requests are two request ids"
            );
            assert_eq!(
                again.status, first.status,
                "{label}: a repeat answers the same status"
            );
            assert_eq!(
                again.text.replace(&again.request_id, &first.request_id),
                first.text,
                "{label}: a repeat answers the same bytes but for its own request id"
            );
            println!("{OBS}{}", json::json!({"label": label}));
        }
        s.finish();
        println!("{DONE}{fixture}");
        return;
    }
    let fixtures = ["signing".to_string(), "no-signer".to_string()];
    let seen = run_children(VAR, &fixtures, std::time::Duration::from_secs(120));
    assert_eq!(
        seen.len(),
        keys_cases(false).len() + keys_cases(true).len(),
        "every keys case ran in its fixture"
    );
}

// ---------------------------------------------------------------------------------------------
// The named-definition map surface of a plane that declares one.
// ---------------------------------------------------------------------------------------------

use busbar_kernel::plane_driver::registry::{PlaneDecl, PlaneDeclaration};

/// A plane of kind plane, as a test binary registers one: it declares a named-definition list
/// (and nothing in it), so core serves the named-map routes under its section. The named-defs
/// overlay tests (`service_named_defs`) serve their reads under this same section.
pub(crate) static PROBE: PlaneDecl = PlaneDecl {
    declaration: PlaneDeclaration {
        key: "p09542probe",
        fallback: false,
        config_section: PROBE_SECTION,
        scope_kinds: &["p09542probe"],
        subject_noun: "probe",
        admin_noun: "probe",
        audit_kind: "p09542probe",
        signing_domain: None,
        signing_kid_prefix: None,
        owned_config_sections: &[],
        price_optional: &[],
        billable_classes: &[],
        class_parents: &[],
        fee_units: &[],
        metric_families: &[],
        record_kinds: &[],
        required_config_sections: &[],
        trust_keys: &[],
        served_op_classes: &[],
        record_attributes: &[],
        caller_credential_refusal: None,
        metric_labels: &[],
        member_paths: &[],
        member_set_paths: &[],
        words: busbar_contract::member_set::MemberSetWords::CORE,
        want_keys: &[],
    },
    wire_format_names: |_| &["p09542probe"],
    provider_protocols: |_| &[],
    claims: |_| Vec::new(),
    admission: |_| None,
    build: |_, _| Some(Arc::new(())),
    routes: None,
    openapi: None,
    hydrate: None,
    start: None,
    config_validate: None,
    named_def_list: Some(|_, _| Vec::new()),
    named_def_get: Some(|_, _, _| None),
    registry_contains: Some(|_, _, _| false),
    openapi_schemas: None,
    on_swap: None,
    parse_section: None,
    parse_endpoint: None,
    lower_endpoint: None,
    build_runtime: None,
    viewer: None,
    retain_verify_gates: None,
    default_section: None,
    door: None,
};

/// Install the root and publish [`PROBE`], so its section is a named-map section in this process:
/// the roots that serve it and the process that reads the served taxonomy of its routes both need it.
fn publish_probe() {
    crate::dist_root_install::install();
    busbar_kernel::plane_driver::registry::publish_planes(&[&PROBE]);
    assert!(
        busbar_kernel::config::named_map::NamedMapSection::sections()
            .iter()
            .any(|s| s.key() == PROBE_SECTION),
        "the published plane's named-definition list is a named-map section"
    );
}

/// Serve an actual root of `shape` whose plane list holds [`PROBE`], its section configured.
async fn serve_probe(tag: &str, shape: Shape) -> Served {
    publish_probe();
    serve(
        tag,
        Shape {
            probe_plane: true,
            ..shape
        },
    )
    .await
}

/// The named-map routes' path templates (the fixture plane's section, [`PROBE_SECTION`]).
const PROBE_ITEM: &str = "/p095-probe/{name}";
const PROBE_SETTINGS: &str = "/p095-probe/{name}/settings";

/// The named-map error cases, each with the root part that answers it. Every named-map write is
/// the `config` mutation class (10 a minute per principal), so the writes are split over roots:
/// `ephemeral` (no disk base), `writes` and `removes`.
fn named_map_cases() -> Vec<(&'static str, Case)> {
    assert!(
        PROBE_ITEM.starts_with(&format!("/{PROBE_SECTION}/"))
            && PROBE_SETTINGS.starts_with(PROBE_ITEM),
        "the templates are the probe section's"
    );
    let x = format!("/{PROBE_SECTION}/x");
    let ghost = format!("/{PROBE_SECTION}/ghost");
    let ghost_settings = format!("{ghost}/settings");
    let def = Some(r#"{"url":"https://probe.example/x"}"#);
    let settings = Some(r#"{"settings":{}}"#);
    vec![
        (
            "ephemeral",
            c!(
                "put_no_disk_base",
                "PUT",
                PROBE_ITEM,
                x.as_str(),
                None,
                def,
                BAD,
                INVALID,
                "no_disk_base"
            ),
        ),
        (
            "writes",
            c!(
                "put_malformed_body",
                "PUT",
                PROBE_ITEM,
                x.as_str(),
                None,
                Some("{"),
                BAD,
                INVALID,
                "malformed_body"
            ),
        ),
        (
            "writes",
            c!(
                "put_bad_if_match",
                "PUT",
                PROBE_ITEM,
                x.as_str(),
                Some(BAD_ETAG),
                def,
                BAD,
                INVALID,
                "malformed_if_match"
            ),
        ),
        (
            "writes",
            c!(
                "put_stale_if_match",
                "PUT",
                PROBE_ITEM,
                x.as_str(),
                Some(STALE),
                def,
                CONFLICT,
                VERSION,
                "stale_if_match"
            ),
        ),
        (
            "writes",
            c!(
                "patch_malformed_body",
                "PATCH",
                PROBE_SETTINGS,
                ghost_settings.as_str(),
                None,
                Some("{"),
                BAD,
                INVALID,
                "malformed_body"
            ),
        ),
        (
            "writes",
            c!(
                "patch_bad_if_match",
                "PATCH",
                PROBE_SETTINGS,
                ghost_settings.as_str(),
                Some(BAD_ETAG),
                settings,
                BAD,
                INVALID,
                "malformed_if_match"
            ),
        ),
        (
            "writes",
            c!(
                "patch_stale_if_match",
                "PATCH",
                PROBE_SETTINGS,
                ghost_settings.as_str(),
                Some(STALE),
                settings,
                CONFLICT,
                VERSION,
                "stale_if_match"
            ),
        ),
        (
            "writes",
            c!(
                "patch_unknown",
                "PATCH",
                PROBE_SETTINGS,
                ghost_settings.as_str(),
                None,
                settings,
                MISSING,
                NOT_FOUND,
                "unknown_resource"
            ),
        ),
        (
            "removes",
            c!(
                "delete_bad_if_match",
                "DELETE",
                PROBE_ITEM,
                ghost.as_str(),
                Some(BAD_ETAG),
                None,
                BAD,
                INVALID,
                "malformed_if_match"
            ),
        ),
        (
            "removes",
            c!(
                "delete_stale_if_match",
                "DELETE",
                PROBE_ITEM,
                ghost.as_str(),
                Some(STALE),
                None,
                CONFLICT,
                VERSION,
                "stale_if_match"
            ),
        ),
        (
            "removes",
            c!(
                "delete_unknown",
                "DELETE",
                PROBE_ITEM,
                ghost.as_str(),
                None,
                None,
                MISSING,
                NOT_FOUND,
                "unknown_resource"
            ),
        ),
        (
            "removes",
            c!(
                "get_unknown",
                "GET",
                PROBE_ITEM,
                ghost.as_str(),
                None,
                None,
                MISSING,
                NOT_FOUND,
                "unknown_resource"
            ),
        ),
    ]
}

#[tokio::test]
async fn named_map_error_surface_answers_its_declared_taxonomy() {
    const VAR: &str = "BUSBAR_P095_42_NAMED_MAP_PART";
    const PARTS: [&str; 3] = ["ephemeral", "writes", "removes"];
    if let Ok(part) = std::env::var(VAR) {
        let shape = Shape {
            ephemeral: part == "ephemeral",
            ..Shape::default()
        };
        let s = serve_probe(&format!("p095-42-named-map-{part}"), shape).await;
        for (_, case) in named_map_cases().into_iter().filter(|(p, _)| *p == part) {
            let answer = s
                .try_call(case.method, &case.path, case.if_match, case.body.as_deref())
                .await;
            let line = match answer {
                Ok(answer) => json::json!({
                    "label": case.label,
                    "status": answer.status,
                    "code": answer.code(),
                    "reason": answer.reason(),
                    "text": answer.text,
                }),
                Err(error) => json::json!({ "label": case.label, "status": 0, "text": error }),
            };
            println!("{OBS}{line}");
        }
        s.finish();
        println!("{DONE}{part}");
        return;
    }
    let parts: Vec<String> = PARTS.iter().map(|p| p.to_string()).collect();
    let mut answers = BTreeMap::new();
    for observation in run_children(VAR, &parts, std::time::Duration::from_secs(120)) {
        let label = observation["label"]
            .as_str()
            .expect("a labelled answer")
            .to_owned();
        assert!(
            answers.insert(label.clone(), observation).is_none(),
            "duplicate answer for {label}"
        );
    }
    publish_probe();
    let mut failures = Vec::new();
    for (_, case) in named_map_cases() {
        let Some(answer) = answers.remove(case.label) else {
            failures.push(format!("{}: no answer", case.label));
            continue;
        };
        let status = answer["status"].as_u64().unwrap_or_default() as u16;
        let (code, reason) = (answer["code"].as_str(), answer["reason"].as_str());
        if (status, code, reason) != (case.status, Some(case.code), Some(case.reason)) {
            failures.push(format!(
                "{}: expected {} {} {}, answered {status} {}",
                case.label, case.status, case.code, case.reason, answer["text"]
            ));
            continue;
        }
        let declared = declared_errors(method_tag(case.method), case.template);
        if !declares(declared, status, code, reason) {
            failures.push(format!(
                "{}: {} {} answered {status} {reason:?}, undeclared ({declared:?})",
                case.label, case.method, case.template
            ));
        }
    }
    for label in answers.keys() {
        failures.push(format!("{label}: unexpected answer"));
    }
    assert!(
        failures.is_empty(),
        "the named-map routes off their declared taxonomy:\n  {}",
        failures.join("\n  ")
    );
}

#[tokio::test]
async fn named_map_section_routes_answer_wrong_method_unknown_name_and_bad_body() {
    const CHILD: &str = "BUSBAR_P095_42_NAMED_MAP_ROUTES";
    const WITNESS: &str = "P095-42 named-map section routes completed";
    isolated!(CHILD, WITNESS);
    let s = serve_probe("p095-42-named-map-routes", BASE).await;
    let root = format!("/{PROBE_SECTION}");
    let item = format!("{root}/served-surface-probe");
    let settings = format!("{item}/settings");
    #[allow(clippy::type_complexity)] // a one-off table of heterogeneous probe rows
    let cases: [(&str, &String, Option<&str>, u16, &str, &str); 7] = [
        (
            "POST",
            &root,
            Some("{}"),
            405,
            "method_not_allowed",
            "wrong method on the root",
        ),
        (
            "POST",
            &item,
            Some("{}"),
            405,
            "method_not_allowed",
            "wrong method on one name",
        ),
        (
            "PUT",
            &settings,
            Some("{}"),
            405,
            "method_not_allowed",
            "wrong method on settings",
        ),
        ("GET", &item, None, 404, NOT_FOUND, "unknown name"),
        (
            "DELETE",
            &item,
            None,
            404,
            NOT_FOUND,
            "unknown name, deleted",
        ),
        (
            "PUT",
            &item,
            Some("{"),
            400,
            INVALID,
            "malformed definition body",
        ),
        (
            "PATCH",
            &settings,
            Some("{"),
            400,
            INVALID,
            "malformed settings body",
        ),
    ];
    for (method, path, body, status, code, what) in cases {
        let answer = s.call(method, path, None, body).await;
        assert_eq!(
            (answer.status, answer.code()),
            (status, Some(code)),
            "{what}: {method} {path}: {}",
            answer.text
        );
    }
    let listed = s.call("GET", &root, None, None).await;
    assert_eq!(listed.status, 200, "the section lists: {}", listed.text);
    s.finish();
    println!("{WITNESS}");
}

// ---------------------------------------------------------------------------------------------
// A plugin reload over config files that no longer parse.
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn plugin_reload_reports_an_unrebuildable_disk_config() {
    const CHILD: &str = "BUSBAR_P095_42_PLUGIN_RELOAD";
    const WITNESS: &str = "P095-42 plugin reload over a broken disk config completed";
    isolated!(CHILD, WITNESS);
    let s = serve(
        "p095-42-plugin-reload",
        Shape {
            broken_disk: true,
            ..Shape::default()
        },
    )
    .await;
    let before = s.call("GET", "/config", None, None).await;
    let versions_before = s.call("GET", "/config/versions", None, None).await;
    assert_eq!(before.status, 200, "{}", before.text);

    let answer = s.call("POST", "/plugins/reload", None, None).await;
    assert_eq!(
        (answer.status, answer.code()),
        (BAD, Some(INVALID)),
        "a reload over an unreadable disk config: {}",
        answer.text
    );
    let declared = declared_errors(MethodTag::Post, "/plugins/reload");
    assert!(
        declares(declared, answer.status, answer.code(), answer.reason()),
        "the reload answered {} {:?} {:?}, which POST /plugins/reload does not declare \
         ({declared:?}): {}",
        answer.status,
        answer.code(),
        answer.reason(),
        answer.text
    );

    let after = s.call("GET", "/config", None, None).await;
    let versions_after = s.call("GET", "/config/versions", None, None).await;
    for read in [&after, &versions_before, &versions_after] {
        assert_eq!(read.status, 200, "{}", read.text);
    }
    assert!(!before.etag.is_empty(), "the config read carries its ETag");
    assert_eq!(
        after.etag, before.etag,
        "the refused reload installed no generation"
    );
    assert_eq!(
        versions_after.body, versions_before.body,
        "the refused reload recorded no version"
    );
    s.finish();
    println!("{WITNESS}");
}

// ---------------------------------------------------------------------------------------------
// The served OpenAPI document.
// ---------------------------------------------------------------------------------------------

/// Whether a request schema is an object in every union branch. A `$ref` resolves (a missing or
/// scalar component fails), and an explicit non-object type fails.
fn object_request_schema(
    schema: &json::Value,
    schemas: &json::Map,
    depth: usize,
    enclosing_object: bool,
) -> bool {
    if depth > 32 || !schema.is_object() {
        return false;
    }
    if schema.get("type").is_some_and(|kind| kind != "object") {
        return false;
    }
    let object = enclosing_object || schema["type"] == "object";
    if let Some(reference) = schema.get("$ref") {
        return reference
            .as_str()
            .and_then(|reference| reference.strip_prefix("#/components/schemas/"))
            .and_then(|name| schemas.get(&name))
            .is_some_and(|target| object_request_schema(target, schemas, depth + 1, object));
    }
    if let Some(branches) = schema.get("oneOf").or_else(|| schema.get("anyOf")) {
        return branches.as_array().is_some_and(|branches| {
            !branches.is_empty()
                && branches
                    .iter()
                    .all(|branch| object_request_schema(branch, schemas, depth + 1, object))
        });
    }
    if let Some(parts) = schema.get("allOf") {
        return parts.as_array().is_some_and(|parts| {
            let object = object
                || parts
                    .iter()
                    .any(|part| object_request_schema(part, schemas, depth + 1, false));
            !parts.is_empty()
                && object
                && parts
                    .iter()
                    .all(|part| object_request_schema(part, schemas, depth + 1, object))
        });
    }
    object
}

#[test]
fn openapi_object_body_unions_reject_scalar_and_missing_branches() {
    let schemas = json::json!({
        "Object": {"type": "object"},
        "Scalar": {"type": "string"}
    });
    let schemas = schemas.as_object().unwrap();
    for keyword in ["oneOf", "anyOf"] {
        let mut union = json::json!({
            (keyword): [{"$ref": "#/components/schemas/Object"}, {"type": "object"}]
        });
        assert!(object_request_schema(&union, schemas, 0, false), "{union}");
        for invalid in [
            json::json!({"$ref": "#/components/schemas/Scalar"}),
            json::json!({"$ref": "#/components/schemas/Missing"}),
            json::json!({"type": "string"}),
        ] {
            union[keyword][1] = invalid;
            assert!(!object_request_schema(&union, schemas, 0, false), "{union}");
        }
        union[keyword] = json::json!([]);
        assert!(!object_request_schema(&union, schemas, 0, false), "{union}");
    }
    let all_of =
        json::json!({"allOf": [{"$ref": "#/components/schemas/Object"}, {"required": ["a"]}]});
    assert!(object_request_schema(&all_of, schemas, 0, false));
    let scalar_all_of = json::json!({"allOf": [{"$ref": "#/components/schemas/Scalar"}]});
    assert!(!object_request_schema(&scalar_all_of, schemas, 0, false));
}

#[test]
fn openapi_every_mutating_operation_declares_a_request_body() {
    // The mutating operations that take no body: a client calls each with none.
    const BODYLESS: &[(&str, &str)] = &[
        ("post", "/config/reload"),
        ("post", "/plugins/reload"),
        ("post", "/plugins/{kind}/{name}/reopen"),
        ("post", "/keys/{id}/revoke"),
        ("post", "/keys/{id}/rotate"),
        ("post", "/chain-break"),
        ("delete", "/groups/{name}"),
        ("delete", "/hooks/{name}"),
        ("delete", "/hooks/{name}/attachments/{target}"),
        ("delete", "/keys/{id}"),
        ("delete", "/overlay/{section}"),
        ("delete", "/plugins/{file}"),
    ];
    // 26 since the money switch deleted the two ledger recovery verbs (POST /ledger/recovery/list
    // and /resolve, both bodied); 25 since A33C-ADJUST (58f670b454, PM ruling
    // R1-VS-DEL-ADMIN-ADJUST) deleted POST /admin/adjust (bodied). No other mutating operation
    // changed.
    const BODIED: usize = 25;
    let doc = served_document();
    let schemas = doc["components"]["schemas"].as_object().expect("schemas");
    let mut declared = 0usize;
    let mut bodyless_seen = BTreeSet::new();
    for (path, methods) in doc["paths"].as_object().expect("paths") {
        let rel = path.strip_prefix(ADMIN_PREFIX).unwrap_or(path);
        for (method, op) in methods.as_object().expect("methods") {
            if !matches!(method, "post" | "put" | "patch" | "delete") {
                continue;
            }
            let body = op.get("requestBody");
            if BODYLESS.contains(&(method, rel)) {
                assert!(
                    body.is_none(),
                    "{method} {rel} is declared bodyless but documents a requestBody"
                );
                bodyless_seen.insert((method.to_owned(), rel.to_string()));
                continue;
            }
            let body = body.unwrap_or_else(|| {
                panic!(
                    "{method} {rel} documents no requestBody and is not declared bodyless: a \
                     client cannot construct a call to it"
                )
            });
            let schema = &body["content"]["application/json"]["schema"];
            assert!(
                object_request_schema(schema, schemas, 0, false),
                "{method} {rel} requestBody must resolve to object schemas in every union \
                 branch: {schema}"
            );
            declared += 1;
        }
    }
    assert_eq!(
        bodyless_seen.len(),
        BODYLESS.len(),
        "every BODYLESS entry names a served operation; saw {bodyless_seen:?}"
    );
    assert_eq!(
        declared, BODIED,
        "{BODIED} mutating operations take a body; a change here is a deliberate API change"
    );
}

#[cfg(feature = "openapi-schema")]
#[tokio::test]
async fn openapi_host_authoring_uses_installed_oauth_owner_and_loader_parser() {
    const CHILD: &str = "BUSBAR_P095_42_HOST_AUTHORING";
    const WITNESS: &str = "P095-42 host authoring forms completed";
    isolated!(CHILD, WITNESS);
    // The root's registrations, its OAuth owner among them, as main makes them.
    crate::dist_root_install::install();
    let doc = json::to_value(&busbar_openapi_gen::openapi_doc())
        .expect("the generated administrative document is JSON");
    let definitions = &doc["x-busbar-config-schemas"]["schema"]["$defs"];

    let oauth = &definitions["IssuerInput"];
    assert_eq!(
        *oauth,
        busbar_core_oauth2::config::input_schema(),
        "the issuer form is the installed owner's own grammar, verbatim"
    );
    assert_eq!(
        oauth["x-busbar-input-owner"],
        "busbar-core-oauth2::config::OauthAsCfg/AsIdentity"
    );
    assert!(
        oauth.get("x-busbar-supported").is_none() && oauth.get("not").is_none(),
        "a build with an OAuth owner never publishes the unsupported form: {oauth}"
    );

    let plugins = &definitions["Plugins"];
    assert_eq!(
        plugins["additionalProperties"], false,
        "the loader's form is closed, as its parser is"
    );
    let published = plugins["properties"]
        .as_object()
        .expect("the loader's published fields");
    assert!(
        published.len() >= 5,
        "the loader publishes its fields: {plugins}"
    );
    assert!(
        published.get(&"first_party_floors").is_none(),
        "the runtime-only rollback floor is not authored input"
    );
    for (field, form) in published {
        let default = form
            .get("default")
            .unwrap_or_else(|| panic!("the loader publishes the default of `{field}`: {form}"));
        let document = json::json!({ (field): default });
        <busbar_kernel::config::PluginsCfg as serde::Deserialize>::deserialize(&document)
            .unwrap_or_else(|e| {
                panic!("the loader's parser refuses `{document}`, a form it publishes: {e}")
            });
    }
    let mut defaults = json::Map::new();
    for (field, form) in published {
        defaults.insert(field, form["default"].clone());
    }
    <busbar_kernel::config::PluginsCfg as serde::Deserialize>::deserialize(&json::Value::from(
        defaults,
    ))
    .expect("the loader's parser accepts every published field together");
    assert!(
        <busbar_kernel::config::PluginsCfg as serde::Deserialize>::deserialize(
            &json::json!({"not_a_loader_field": true})
        )
        .is_err(),
        "a field the loader does not publish is refused by its parser"
    );
    println!("{WITNESS}");
}

// ---------------------------------------------------------------------------------------------
// docs/admin-api.md against the code it describes.
// ---------------------------------------------------------------------------------------------

const ADMIN_API_DOC: &str = include_str!("../../../../../docs/admin-api.md");

#[test]
fn overlay_reset_doc_row_matches_the_section_set() {
    use busbar_kernel::config::overlay::OverlaySection;
    crate::dist_root_install::install();
    let row = ADMIN_API_DOC
        .lines()
        .find(|l| {
            l.trim_start()
                .starts_with("| `DELETE /overlay/{section}` |")
        })
        .expect("docs/admin-api.md has a `DELETE /overlay/{section}` row");
    let (_, after) = row
        .split_once("(`section` ∈ ")
        .expect("the row states the section set as \"(`section` ∈ …)\"");
    let enumerated = after
        .split_once(')')
        .expect("the section set is parenthesised")
        .0;
    let doc_sections: BTreeSet<&str> = enumerated.split('`').skip(1).step_by(2).collect();
    assert!(
        doc_sections.len() >= 4,
        "only {} section names parsed out of the doc row: {enumerated:?}",
        doc_sections.len()
    );
    let all = OverlaySection::all();
    let code_sections: BTreeSet<&str> = all.iter().map(|s| s.as_str()).collect();
    assert_eq!(
        code_sections.len(),
        all.len(),
        "OverlaySection::all() yields a duplicate wire name"
    );
    let missing_from_doc: Vec<_> = code_sections.difference(&doc_sections).collect();
    let missing_from_code: Vec<_> = doc_sections.difference(&code_sections).collect();
    assert!(
        missing_from_doc.is_empty() && missing_from_code.is_empty(),
        "docs/admin-api.md's `DELETE /overlay/{{section}}` row has drifted from the sections the \
         served route resets.\nResettable but absent from the doc: {missing_from_doc:?}\nIn the \
         doc but refused 400 unknown_section: {missing_from_code:?}"
    );
    for name in &doc_sections {
        assert!(
            OverlaySection::parse(name).is_some(),
            "the doc lists section `{name}` but the route refuses it"
        );
    }
}

#[test]
fn rate_limit_doc_table_matches_classifier() {
    use busbar_kernel::ratelimit::{classify_admin_mutation, MutationClass};
    crate::dist_root_install::install();
    busbar_core_admin::install();
    // Every served mutation passes the kernel admin gate, which spends the budget
    // `classify_admin_mutation` names (a declared class, else the path's) before any handler
    // (or the verb loop) answers.
    let row = ADMIN_API_DOC
        .lines()
        .find(|l| l.trim_start().starts_with("| config | 10/min |"))
        .expect("docs/admin-api.md has a `config` row in the mutation rate-limit table");
    let mut doc_config: BTreeSet<(String, String)> = BTreeSet::new();
    for token in row.split('`').skip(1).step_by(2) {
        let (methods, path) = token
            .split_once(' ')
            .unwrap_or_else(|| panic!("doc token {token:?} is not \"METHOD /path\""));
        for method in methods.split('|') {
            assert!(
                matches!(method, "POST" | "PUT" | "PATCH" | "DELETE"),
                "doc token {token:?} names {method:?}, no mutation method"
            );
            doc_config.insert((method.to_string(), path.to_string()));
        }
    }
    assert!(
        doc_config.len() >= 6,
        "only {} endpoints parsed out of the doc's config row: {row:?}",
        doc_config.len()
    );
    let doc = served_document();
    let mut code_config: BTreeSet<(String, String)> = BTreeSet::new();
    for (path, item) in doc["paths"].as_object().expect("paths") {
        let rel = path.strip_prefix(ADMIN_PREFIX).unwrap_or(path);
        for (key, _) in item.as_object().expect("a path item") {
            let method = key.to_ascii_uppercase();
            if matches!(method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
                && classify_admin_mutation(&[], &method, path) == MutationClass::Config
            {
                code_config.insert((method, rel.to_string()));
            }
        }
    }
    let missing_from_doc: Vec<_> = code_config.difference(&doc_config).collect();
    let missing_from_code: Vec<_> = doc_config.difference(&code_config).collect();
    assert!(
        missing_from_doc.is_empty() && missing_from_code.is_empty(),
        "docs/admin-api.md's config-class row has drifted from the served classifier.\nServed \
         and classified config but not in the doc: {missing_from_doc:?}\nIn the doc but not a \
         served config-class mutation: {missing_from_code:?}"
    );
}

/// APPROVE-RATE (P095-42 E:150), security: `POST /agents/{name}/approve` is a trust verb, and
/// docs/admin-api.md holds it to the config budget (10/min), not the 6x-looser CRUD one. On the
/// served actual root, one principal's approves in one window are admitted up to the config budget
/// (each answered by the route itself, refused or not: failed attempts spend too) and the next is
/// shed `429 rate_limited` before the route runs; the CRUD budget of the same principal in the same
/// window was never spent by them, so a CRUD mutation is still admitted.
#[tokio::test]
async fn agent_approve_is_held_at_the_config_budget() {
    use busbar_kernel::ratelimit::{MutationClass, MUTATION_RATE_WINDOW_SECS};
    const CHILD: &str = "BUSBAR_APPROVE_RATE_CONFIG_BUDGET";
    const WITNESS: &str = "APPROVE-RATE config budget completed";
    isolated!(CHILD, WITNESS);
    let s = serve("approve-rate-config-budget", Shape::default()).await;
    let budget = MutationClass::Config.limit();
    // The budget is per fixed window: start the run where every request below lands in one
    // window (a local root answers the eleven in well under the margin left).
    let into = busbar_kernel::store::now() % MUTATION_RATE_WINDOW_SECS;
    if into + 20 > MUTATION_RATE_WINDOW_SECS {
        tokio::time::sleep(std::time::Duration::from_secs(
            MUTATION_RATE_WINDOW_SECS - into + 1,
        ))
        .await;
    }
    let window = busbar_kernel::store::now() / MUTATION_RATE_WINDOW_SECS;
    let body = format!(r#"{{"fingerprint":"{}"}}"#, "a".repeat(64));
    for attempt in 1..=budget {
        let answer = s
            .call("POST", "/agents/billing/approve", None, Some(&body))
            .await;
        assert_ne!(
            answer.status, 429,
            "approve {attempt} of a {budget}/min budget was shed: {}",
            answer.text
        );
    }
    let over = s
        .call("POST", "/agents/billing/approve", None, Some(&body))
        .await;
    let crud = s
        .call("POST", "/keys", None, Some(r#"{"name":"after-approves"}"#))
        .await;
    assert_eq!(
        busbar_kernel::store::now() / MUTATION_RATE_WINDOW_SECS,
        window,
        "the run stayed inside one budget window"
    );
    assert_eq!(
        (over.status, over.code()),
        (429, Some("rate_limited")),
        "approve {} in one window must be shed by the {budget}/min config budget: {}",
        budget + 1,
        over.text
    );
    assert!(
        (200..300).contains(&crud.status),
        "the approves spent the config budget, not CRUD: a CRUD mutation in the same window is \
         admitted: {} {}",
        crud.status,
        crud.text
    );
    s.finish();
    println!("{WITNESS}");
}

/// E:151: the served `GET /openapi.json` is core's document plus the admin fragments of the planes
/// the deployment installs, and no other. Every core path is served as core wrote it; every other
/// operation is marked `x-busbar-plane` and is one of the admin routes its plane instance's
/// `/kinds` row says that instance's seats mount. The LLM plane is installed (its `pools` block),
/// so its admin views are served under it; the linked tool and agent planes are not installed, so
/// none of their admin verbs is.
#[tokio::test]
async fn served_openapi_lists_only_the_configured_planes() {
    const OPERATIONS: [&str; 8] = [
        "get", "put", "post", "delete", "options", "head", "patch", "trace",
    ];
    let s = serve("served-openapi-planes", LLM_PLANE).await;
    let served = s.call("GET", "/openapi.json", None, None).await;
    assert_eq!(served.status, 200, "GET /openapi.json: {}", served.text);
    crate::install_admin_openapi();
    let core = json::parse_value(busbar_core_admin::test_support::openapi_json().as_bytes())
        .expect("the core document is JSON");
    for (path, item) in core["paths"].as_object().expect("core paths") {
        assert_eq!(
            &served.body["paths"][path], item,
            "{path} is served as core wrote it"
        );
    }

    let mut plane_operations = BTreeSet::new();
    for (path, item) in served.body["paths"].as_object().expect("served paths") {
        if !core["paths"][path].is_null() {
            continue;
        }
        for (method, operation) in item.as_object().expect("a path item") {
            if !OPERATIONS.contains(&method) {
                continue;
            }
            let plane = operation["x-busbar-plane"].as_str().unwrap_or_else(|| {
                panic!("{method} {path} is no core operation and names no plane: {operation}")
            });
            plane_operations.insert((
                plane.to_owned(),
                method.to_ascii_uppercase(),
                path.to_owned(),
            ));
        }
    }

    let row = s.call("GET", "/kinds/llm/instances/llm", None, None).await;
    assert_eq!(row.status, 200, "the installed llm instance: {}", row.text);
    let mut mounted = BTreeSet::new();
    for route in row.body["runtime"]["plane"]["routes"]
        .as_array()
        .expect("the llm row lists the admin routes its seats mount")
    {
        let path = route["path"].as_str().expect("a mounted route's path");
        for method in route["methods"]
            .as_array()
            .expect("a mounted route's methods")
        {
            mounted.insert((
                "llm".to_owned(),
                method.as_str().expect("a method word").to_owned(),
                path.to_owned(),
            ));
        }
    }
    for view in ["/models", "/pools"] {
        let path = busbar_kernel::api::ap(view);
        assert!(
            mounted.contains(&("llm".to_owned(), "GET".to_owned(), path.clone())),
            "the installed llm plane mounts GET {path}: {mounted:?}"
        );
    }
    assert_eq!(
        plane_operations, mounted,
        "the served document's plane operations are exactly the installed llm plane's admin routes"
    );
    for verb in [
        "/tools/{name}/health",
        "/tools/{name}/changes",
        "/tools/{name}/connect",
        "/agents/{name}/connect",
    ] {
        let path = busbar_kernel::api::ap(verb);
        assert!(
            served.body["paths"][path.as_str()].is_null(),
            "{path} belongs to a plane this deployment does not install, yet it is served"
        );
    }
    s.finish();
}

/// The outcome tokens the admin audit stream writes (`busbar_contract::vocab`: the engine's own
/// rows use `applied`, `rejected` and `degraded`), each of which docs/admin-api.md (the
/// "Audit coverage" section and the `GET /audit` row) and the OpenAPI `AuditEntry.outcome`
/// description must publish, so a client branching on `outcome` knows every value it can meet.
#[test]
fn every_admin_audit_outcome_is_published_in_the_doc_and_the_openapi_spec() {
    use busbar_contract::vocab::{OUTCOME_APPLIED, OUTCOME_DEGRADED, OUTCOME_REJECTED};
    const OPENAPI: &str = include_str!("../../../../../dist/default/openapi.json");
    let outcomes = [OUTCOME_APPLIED, OUTCOME_REJECTED, OUTCOME_DEGRADED];
    let start = ADMIN_API_DOC
        .find("### Audit coverage and bounded range retrieval")
        .expect("docs/admin-api.md has the \"Audit coverage\" section");
    let rest = &ADMIN_API_DOC[start + 4..];
    let section = &rest[..rest.find("\n### ").unwrap_or(rest.len())];
    let row = ADMIN_API_DOC
        .lines()
        .find(|l| l.trim_start().starts_with("| `GET /audit` |"))
        .expect("docs/admin-api.md has a `GET /audit` row");
    let doc = json::parse_value(OPENAPI.as_bytes()).expect("dist/default/openapi.json parses");
    let outcome = &doc["components"]["schemas"]["AuditEntry"]["properties"]["outcome"];
    let described = outcome["description"]
        .as_str()
        .expect("AuditEntry.outcome carries a description");
    for outcome in outcomes {
        assert!(
            section.contains(&format!("\"{outcome}\"")),
            "the doc's \"Audit coverage\" section does not name the audit outcome \"{outcome}\""
        );
        assert!(
            row.contains(&format!("`{outcome}`")),
            "the doc's `GET /audit` row does not name the audit outcome `{outcome}`"
        );
        assert!(
            described.contains(&format!("`{outcome}`")),
            "the OpenAPI AuditEntry.outcome description does not name the audit outcome `{outcome}`"
        );
    }
}
