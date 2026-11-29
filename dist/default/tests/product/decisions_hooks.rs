// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Decisions hook cells on the native path: the shipped binary, the webrequest hook dropped in as a
//! signed MIN-3 image, a decisions request on the data listener (the plane declares no dedicated
//! ingress need, so it serves on the host's) and the operator's admin listener. Every fact asserted crossed a socket: what the caller was answered, what the
//! hook's far end was asked, what the provider received, what the admin API states.
//!
//! These replace the door-served cases deleted by 239c3bddf6 (cut-root TESTS.tsv rows 576, 617-621).

#![cfg(unix)]
#![cfg(all(linked_section_decisions, linked_section_pools))]

#[path = "../common/mod.rs"]
mod common;
#[path = "../e2e_support/mod.rs"]
mod e2e_support;

mod decisions_hooks {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use busbar_contract::json::{json, JsonContainerTrait as _, JsonValueTrait as _, Value};

    use crate::common;
    use crate::e2e_support::{post_json, Deployment, Node, Reply, WEBREQUEST_HOOK_IMAGE};

    /// The caller's decisions request.
    /// It names its model: the walk judges the key's grant on the item the request names.
    const CALLER: &[u8] = br#"{"model":"jev-1","state":{"amount":7}}"#;

    /// The document the rewrite hook replaces the request with.
    const REWRITTEN: &str = r#"{"model":"jev-1","state":{"amount":0}}"#;

    /// The provider's decision.
    const DECIDED: &str =
        r#"{"request_id":"req_hooks","usage":{"units":1},"answers":{"decision":"approve"}}"#;

    /// The words a policy refusal is stated in: never the hook's own message.
    const REFUSED_BY_POLICY: &str = "the request was refused by policy";

    type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

    /// A far end's connection, plaintext or TLS.
    trait ReadWrite: Read + Write {}
    impl<T: Read + Write> ReadWrite for T {}

    /// One HTTP/1.1 request read off `conn`: its head and its `Content-Length` body.
    fn read_request(conn: &mut impl Read) -> Option<(String, Vec<u8>)> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            let n = conn.read(&mut chunk).ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let len = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        let mut body = buf[head_end..].to_vec();
        while body.len() < len {
            let n = conn.read(&mut chunk).ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        Some((head, body))
    }

    /// A loopback far end that keeps every request it was sent and answers each with `answer`;
    /// over TLS (its own private CA, a leaf for `127.0.0.1`) when `ca_pem` is set.
    struct FarEnd {
        port: u16,
        seen: Seen,
        ca_pem: Option<String>,
    }

    impl FarEnd {
        fn start(answer: fn(&[u8]) -> String) -> FarEnd {
            Self::start_with(answer, None)
        }

        /// A far end over TLS: the admin API grants no plaintext acceptance (`insecure_transport`
        /// is the base config file's alone), so a hook the operator registers there dials TLS,
        /// verified against `outbound.tls`.
        fn start_tls(answer: fn(&[u8]) -> String) -> FarEnd {
            use busbar_contract::crypto::testing::rcgen;
            let ca_key = rcgen::KeyPair::generate().expect("the far end's CA key");
            let mut ca_params =
                rcgen::CertificateParams::new(Vec::new()).expect("the CA parameters");
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            let ca = ca_params.self_signed(&ca_key).expect("the far end's CA");
            let issuer = rcgen::Issuer::new(ca_params, ca_key);
            let leaf_key = rcgen::KeyPair::generate().expect("the far end's leaf key");
            let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
                .expect("the leaf's IP SAN")
                .signed_by(&leaf_key, &issuer)
                .expect("the far end's leaf");
            let config = busbar_contract::crypto::tls::server_config(|builder| {
                builder.with_no_client_auth().with_single_cert(
                    vec![leaf.der().clone()],
                    rustls::pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der())
                        .expect("the leaf key's DER"),
                )
            })
            .expect("the far end's TLS configuration");
            Self::start_with(answer, Some((config, ca.pem())))
        }

        fn start_with(
            answer: fn(&[u8]) -> String,
            tls: Option<(Arc<rustls::ServerConfig>, String)>,
        ) -> FarEnd {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind a far end");
            let port = listener.local_addr().expect("its address").port();
            let seen: Seen = Arc::default();
            let log = Arc::clone(&seen);
            let (config, ca_pem) =
                tls.map_or((None, None), |(config, ca)| (Some(config), Some(ca)));
            std::thread::spawn(move || {
                for conn in listener.incoming().flatten() {
                    let log = Arc::clone(&log);
                    let config = config.clone();
                    std::thread::spawn(move || {
                        let timeout = Some(Duration::from_secs(20));
                        if conn.set_read_timeout(timeout).is_err()
                            || conn.set_write_timeout(timeout).is_err()
                        {
                            return;
                        }
                        let exchange = |mut conn: &mut dyn ReadWrite| {
                            let Some((head, body)) = read_request(&mut conn) else {
                                return;
                            };
                            let reply = answer(&body);
                            log.lock().expect("the far end's log").push((head, body));
                            common::upstream::respond(&mut conn, 200, &reply);
                        };
                        let mut conn = conn;
                        match config {
                            None => exchange(&mut conn),
                            Some(config) => {
                                let Ok(mut session) = rustls::ServerConnection::new(config) else {
                                    return;
                                };
                                if session.complete_io(&mut conn).is_err() {
                                    return;
                                }
                                exchange(&mut rustls::StreamOwned::new(session, conn));
                            }
                        }
                    });
                }
            });
            FarEnd { port, seen, ca_pem }
        }

        fn url(&self) -> String {
            let scheme = if self.ca_pem.is_some() {
                "https"
            } else {
                "http"
            };
            format!("{scheme}://127.0.0.1:{}/", self.port)
        }

        fn bodies(&self) -> Vec<Vec<u8>> {
            self.seen
                .lock()
                .expect("the far end's log")
                .iter()
                .map(|(_, body)| body.clone())
                .collect()
        }

        /// How many of the webrequest envelopes this far end was sent carry `op`.
        fn ops(&self, op: &str) -> usize {
            self.bodies()
                .iter()
                .filter(|body| {
                    busbar_contract::json::parse_value(body)
                        .is_ok_and(|envelope| envelope["op"].as_str() == Some(op))
                })
                .count()
        }

        /// How many `decide` envelopes this far end was sent on the request path `path`.
        fn decides_at(&self, path: &str) -> usize {
            let line = format!("POST {path} ");
            self.seen
                .lock()
                .expect("the far end's log")
                .iter()
                .filter(|(head, body)| head.starts_with(&line) && op_of(body) == "decide")
                .count()
        }
    }

    fn op_of(body: &[u8]) -> String {
        busbar_contract::json::parse_value(body)
            .ok()
            .and_then(|envelope| envelope["op"].as_str().map(str::to_owned))
            .unwrap_or_default()
    }

    fn reject_409(body: &[u8]) -> String {
        match op_of(body).as_str() {
            "decide" => json!({"reject": {"status": 409, "message": "no decisions today"}}),
            _ => json!({}),
        }
        .to_string()
    }

    fn reject_403(body: &[u8]) -> String {
        match op_of(body).as_str() {
            "decide" => json!({"reject": {"status": 403, "message": "decisions closed"}}),
            _ => json!({}),
        }
        .to_string()
    }

    fn rewrite(body: &[u8]) -> String {
        match op_of(body).as_str() {
            "transform" => json!({"rewrite": {"messages": [
                {"role": "user", "content": {"model": "jev-1", "state": {"amount": 0}}}
            ]}}),
            _ => json!({}),
        }
        .to_string()
    }

    fn no_opinion(_: &[u8]) -> String {
        json!({}).to_string()
    }

    fn provider(_: &[u8]) -> String {
        DECIDED.to_owned()
    }

    /// Where the hook `cell` is attached.
    #[derive(Clone, Copy)]
    enum Bound {
        /// Core's every-walk attach: the operator registers the hook `global: true` on the admin
        /// listener once the node serves. (`pools.hooks` is the llm plane's block, never every
        /// walk.)
        Global,
        /// `decisions.hooks`: the decisions plane's own walk.
        Section,
    }

    /// The hook `cell`: a webrequest gate at `target`, with this prompt grant and attachment.
    struct Cell<'a> {
        target: &'a FarEnd,
        prompt: &'static str,
        bound: Bound,
    }

    /// Removes the staged image's directory when the case ends.
    struct Staged(PathBuf);

    impl Drop for Staged {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The webrequest image the runner names, signed and dropped into `plugins` under the
    /// fixture publisher, and the deployment's `plugins:` block trusting it. With the variable
    /// unset the distribution is taken to link the image: a node that neither links it nor is
    /// given it refuses to boot, and the case fails there.
    fn stage_webrequest(deployment: Deployment, plugins: &Path) -> Deployment {
        common::needs_dropped_in_plugins(WEBREQUEST_HOOK_IMAGE);
        let Some(path) = std::env::var_os(WEBREQUEST_HOOK_IMAGE) else {
            return deployment;
        };
        let library = PathBuf::from(path);
        assert!(
            library.is_absolute() && library.is_file(),
            "{WEBREQUEST_HOOK_IMAGE} names an existing absolute image: {}",
            library.display()
        );
        std::fs::create_dir_all(plugins).expect("the plugins directory");
        let manifest =
            common::plugins::native_manifest("hook", &library, common::plugins::FIXTURE_PUBLISHER);
        let name = manifest.name.clone();
        assert_eq!(
            name, "busbar-hook-webrequest",
            "the staged hook is the actual webrequest product"
        );
        let image = std::fs::read(&library).expect("the image reads");
        let archive = common::plugins::signed(
            &common::credentials::harness_release_key(),
            manifest,
            &image,
        );
        std::fs::write(plugins.join(format!("{name}.tar.gz")), archive)
            .expect("stage the signed archive");
        deployment
            .section(&format!(
                "plugins: {}\n",
                common::plugins::trusted_config_document(plugins)
            ))
            .env(
                common::credentials::HARNESS_FIRST_PARTY_KEY_ENV,
                &common::credentials::harness_release_key_hex(),
            )
    }

    /// A booted node (decisions are served on its data listener) and a caller's key on it.
    struct Served {
        node: Node,
        token: String,
        _staged: Staged,
    }

    impl Served {
        fn decide(&self) -> Reply {
            post_json(self.node.data, "/v1/systemone", &self.token, CALLER)
        }
    }

    /// One decisions model over the provider at `upstream`, the webrequest image staged, and
    /// (with `cell`) the gate `cell` attached as it says: a `Section` gate defined in the base
    /// config file, a `Global` gate registered by the operator on the admin listener.
    fn served(tag: &str, upstream: &FarEnd, cell: Option<Cell<'_>>) -> Served {
        let staging = std::env::temp_dir().join(format!(
            "busbar-decisions-hooks-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_nanos())
        ));
        let staged = Staged(staging.clone());
        let mut deployment = stage_webrequest(
            Deployment::new(tag).decisions_provider("typesafe", "jev", &upstream.url()),
            &staging.join("plugins"),
        );
        let mut section_hooks = "";
        let mut global = None;
        if let Some(cell) = &cell {
            match cell.bound {
                Bound::Global => {
                    // The admin API takes no `insecure_transport` (a plaintext acceptance is the
                    // base config file's alone), so the operator's hook dials TLS: the base file's
                    // trust store trusts the far end's private CA for its loopback address alone.
                    let ca = cell
                        .target
                        .ca_pem
                        .as_ref()
                        .expect("a hook the admin API registers is reached over TLS");
                    deployment = deployment.section(&format!(
                        "outbound:\n  tls:\n    destinations:\n      - match: \"127.0.0.1\"\n        \
                         trust_anchors: [{ca}]\n",
                        ca = json!(ca),
                    ));
                    global = Some(json!({
                        "name": "cell",
                        "config": {
                            "module": "webrequest",
                            "kind": "gate",
                            "prompt": cell.prompt,
                            "user": "ro",
                            "timeout_ms": 10000,
                            "on_error": "weighted",
                            "settings": { "url": cell.target.url() },
                            "global": true
                        }
                    }))
                }
                Bound::Section => {
                    deployment = deployment.section(&format!(
                        "hooks:\n  cell:\n    module: webrequest\n    kind: gate\n    \
                         prompt: {prompt}\n    user: ro\n    timeout_ms: 10000\n    \
                         on_error: weighted\n    insecure_transport: \
                         {{ accept: plaintext, reason: \"loopback test hook\" }}\n    \
                         settings: {{ url: \"{url}\" }}\n",
                        prompt = cell.prompt,
                        url = cell.target.url(),
                    ));
                    section_hooks = "  hooks: [cell]\n";
                }
            }
        }
        // This date is the release of this synthetic hook fixture, not a provider model.
        deployment = deployment.section(&format!(
            "decisions:\n  \
             insecure_transport: {{ accept: plaintext, reason: \"loopback test upstream\" }}\n  \
             catalog:\n    jev-1:\n      \
             description: \"Busbar Decisions hook test fixture (not a provider model)\"\n      \
             release_date: \"2026-11-09\"\n  \
             models:\n    jev-1:\n      provider: typesafe\n  \
             rate_card:\n    jev-1: {{ units: {{ decision: 1, request: 0, input_tokens: 0, output_tokens: 0 }} }}\n\
             {section_hooks}"
        ));
        let node = deployment.boot();
        if let Some(hook) = global {
            let attached = node.operator("POST", "/api/v1/admin/hooks", Some(&hook));
            assert_eq!(
                attached.status,
                201,
                "the operator registers the global gate: {}",
                attached.text()
            );
            assert_eq!(
                node.operator("GET", "/api/v1/admin/config", None).json()["global_hooks"],
                json!(["cell"]),
                "the gate is attached to every walk"
            );
        }
        // Key access is deny by default: the caller's key is granted the one decisions model.
        let key = node.mint(&json!({
            "name": format!("decisions-hooks-{tag}"),
            "allowed_decisions": ["jev-1"],
        }));
        Served {
            node,
            token: key.token,
            _staged: staged,
        }
    }

    /// The caller's refusal: the hook's own `status`, stated in the policy words with this error
    /// type.
    fn assert_refused(reply: &Reply, status: u16, error_type: &str) {
        assert_eq!(
            reply.status,
            status,
            "the hook's own status: {}",
            reply.text()
        );
        let body = reply.json();
        assert_eq!(body["detail"]["message"], REFUSED_BY_POLICY, "{body}");
        assert_eq!(body["detail"]["error_type"], error_type, "{body}");
    }

    /// What the operator reads of the running configuration: its version, generation, hooks and
    /// global hooks (`GET /config`, with its entity tag), its version history and its hooks.
    fn running(node: &Node) -> (Value, Option<String>, Value, Value) {
        let config = node.operator("GET", "/api/v1/admin/config", None);
        assert_eq!(config.status, 200, "the config read: {}", config.text());
        let body = config.json();
        let snapshot = json!({
            "version": body["version"],
            "config_generation": body["config_generation"],
            "hooks": body["hooks"],
            "global_hooks": body["global_hooks"],
        });
        assert!(
            snapshot["version"].is_u64(),
            "the config states its version: {body}"
        );
        let versions = node.operator("GET", "/api/v1/admin/config/versions", None);
        assert_eq!(
            versions.status,
            200,
            "the versions read: {}",
            versions.text()
        );
        let hooks = node.operator("GET", "/api/v1/admin/hooks", None);
        assert_eq!(hooks.status, 200, "the hooks read: {}", hooks.text());
        (
            snapshot,
            config.header("etag").map(str::to_owned),
            versions.json(),
            hooks.json(),
        )
    }

    /// The webrequest gate's security cells (LEDGER S-R32, S-R33): a refusing gate stops the unit
    /// before any dial, and the base config file's hook is the operator's, not the admin API's.
    mod webrequest_gate {
        use super::*;

        /// Row 617 (SECURITY-OWED row 34): every admin mutation of a hook the base config file
        /// defines is refused 409 and changes nothing: not the running config, its version or
        /// history, not the hook's binding (the far end it asks), not the decisions seat's behaviour.
        #[test]
        fn rejected_file_hook_mutations_keep_actual_native_callers_and_behavior() {
            let upstream = FarEnd::start(provider);
            let hook = FarEnd::start(reject_409);
            let elsewhere = FarEnd::start(no_opinion);
            let s = served(
                "file-authority",
                &upstream,
                Some(Cell {
                    target: &hook,
                    prompt: "ro",
                    bound: Bound::Section,
                }),
            );

            let refused = s.decide();
            assert_refused(&refused, 409, "api_usage_error");
            assert!(
                upstream.bodies().is_empty(),
                "the configured gate refuses before forwarding"
            );
            assert_eq!(hook.ops("decide"), 1, "the configured gate was asked once");

            let before = running(&s.node);
            let base = before.3["items"]
                .as_array()
                .unwrap_or_else(|| panic!("a hooks page has items: {}", before.3))
                .iter()
                .find(|one| one["name"] == "cell")
                .unwrap_or_else(|| panic!("the base hook is listed: {}", before.3))
                .clone();
            // The admin read names a hook's settings keys, never their values: which far end the
            // base hook asks is proven by the far ends themselves, after every refused edit below.
            assert_eq!(
                base["settings_keys"],
                json!(["url"]),
                "the base hook is listed with its own settings: {base}"
            );
            assert!(
                !base.to_string().contains(&hook.url()),
                "the admin read never echoes a hook's settings values: {base}"
            );
            let replacement = json!({
                "kind": "gate",
                "module": "webrequest",
                "settings": {"url": elsewhere.url()},
            });

            for (round, (method, path, request)) in [
                (
                    "POST",
                    "/api/v1/admin/hooks",
                    json!({"name": "cell", "config": replacement.clone()}),
                ),
                (
                    "PUT",
                    "/api/v1/admin/hooks/cell",
                    json!({"config": replacement}),
                ),
                (
                    "PATCH",
                    "/api/v1/admin/hooks/cell/settings",
                    json!({"settings": {"url": elsewhere.url()}}),
                ),
                ("DELETE", "/api/v1/admin/hooks/cell", json!({})),
            ]
            .into_iter()
            .enumerate()
            {
                let answer = s.node.operator(method, path, Some(&request));
                assert_eq!(answer.status, 409, "{method} {path}: {}", answer.text());
                assert!(
                    answer.text().contains("defined in the base config file"),
                    "{method} {path}: {}",
                    answer.text()
                );
                assert_eq!(
                    running(&s.node),
                    before,
                    "{method} {path} changed the running configuration"
                );

                let refused = s.decide();
                assert_refused(&refused, 409, "api_usage_error");
                assert!(
                    upstream.bodies().is_empty(),
                    "after {method} {path} the refused unit reached the provider"
                );
                assert_eq!(
                    hook.ops("decide"),
                    round + 2,
                    "after {method} {path} the configured far end is still the one asked"
                );
                assert!(
                    elsewhere.bodies().is_empty(),
                    "after {method} {path} the refused edit's far end was asked"
                );
            }
        }

        /// Row 618 (SECURITY-OWED row 33): a global gate refuses a decisions request with its own
        /// status, in the policy words, before the provider is dialled.
        #[test]
        fn a_global_gate_refuses_a_decisions_request_before_its_dial() {
            let upstream = FarEnd::start(provider);
            let hook = FarEnd::start_tls(reject_409);
            let s = served(
                "global-gate",
                &upstream,
                Some(Cell {
                    target: &hook,
                    prompt: "ro",
                    bound: Bound::Global,
                }),
            );

            let refused = s.decide();

            assert_refused(&refused, 409, "api_usage_error");
            assert!(hook.ops("decide") >= 1, "the global gate was asked");
            assert!(
                upstream.bodies().is_empty(),
                "the gated unit reached the provider: {:?}",
                upstream.bodies()
            );
        }

        /// Row 620 (SECURITY-OWED row 33): a gate named in `decisions.hooks` refuses the unit with
        /// its own status, in the policy words, before the provider is dialled.
        #[test]
        fn a_gate_named_in_decisions_hooks_refuses_the_unit() {
            let upstream = FarEnd::start(provider);
            let hook = FarEnd::start(reject_403);
            let s = served(
                "section-gate",
                &upstream,
                Some(Cell {
                    target: &hook,
                    prompt: "ro",
                    bound: Bound::Section,
                }),
            );

            let refused = s.decide();

            assert_refused(&refused, 403, "permission_denied");
            assert!(hook.ops("decide") >= 1, "the section's gate was asked");
            assert!(
                upstream.bodies().is_empty(),
                "the gated unit reached the provider: {:?}",
                upstream.bodies()
            );
        }
    }

    /// DES-NATIVE-HOOKS-PARITY B.2(1-2), B.4(1-3): every admin write to the hook registry runs the one
    /// config pipeline. The candidate generation opens every hook it leaves, so a settings PATCH
    /// reaches the native hook, a delete unbinds it, and a refused open commits nothing while the
    /// published generation keeps serving.
    mod admin_writes {
        use super::*;

        /// The operator's global gate `cell` over the TLS far end `hook`.
        fn gated(tag: &str, upstream: &FarEnd, hook: &FarEnd) -> Served {
            served(
                tag,
                upstream,
                Some(Cell {
                    target: hook,
                    prompt: "ro",
                    bound: Bound::Global,
                }),
            )
        }

        fn patch_settings(s: &Served, settings: Value) -> Reply {
            s.node.operator(
                "PATCH",
                "/api/v1/admin/hooks/cell/settings",
                Some(&json!({ "settings": settings })),
            )
        }

        fn config_version(s: &Served) -> Value {
            let config = s.node.operator("GET", "/api/v1/admin/config", None);
            assert_eq!(config.status, 200, "the config read: {}", config.text());
            config.json()["version"].clone()
        }

        /// B.4(1): the PATCH answers 200 only once the hook is reopened with the new settings: the
        /// next decisions request is gated by the hook asking the new URL, never the old one.
        #[test]
        fn a_settings_patch_reaches_the_native_hook() {
            let upstream = FarEnd::start(provider);
            let hook = FarEnd::start_tls(reject_409);
            let s = gated("patch-reaches", &upstream, &hook);
            assert_refused(&s.decide(), 409, "api_usage_error");
            let before = hook.decides_at("/");
            assert!(before >= 1, "the registered gate asks its far end");

            let patched = patch_settings(&s, json!({ "url": format!("{}patched", hook.url()) }));
            assert_eq!(
                patched.status,
                200,
                "the settings PATCH: {}",
                patched.text()
            );

            assert_refused(&s.decide(), 409, "api_usage_error");
            assert!(
                hook.decides_at("/patched") >= 1,
                "the reopened hook asks the patched URL"
            );
            assert_eq!(
                hook.decides_at("/"),
                before,
                "the hook still asks the URL the PATCH replaced"
            );
            assert!(
                upstream.bodies().is_empty(),
                "a gated unit reached the provider"
            );
        }

        /// B.4(3): settings the hook refuses to open with answer 400 `hook_no_ack` with the hook's
        /// own words; nothing is committed and the published hook keeps serving its old settings.
        #[test]
        fn a_settings_patch_the_hook_refuses_to_open_commits_nothing() {
            let upstream = FarEnd::start(provider);
            let hook = FarEnd::start_tls(reject_409);
            let s = gated("patch-refused", &upstream, &hook);
            assert_refused(&s.decide(), 409, "api_usage_error");
            let version = config_version(&s);
            let before = hook.decides_at("/");

            let refused = patch_settings(&s, json!({ "url": "ftp://127.0.0.1/" }));
            assert_eq!(refused.status, 400, "the refused open: {}", refused.text());
            let body = refused.json();
            assert_eq!(body["error"]["reason"], "hook_no_ack", "{body}");
            assert!(
                body["error"]["details"]["text"]
                    .as_str()
                    .is_some_and(|text| text.contains("http:// or https://")),
                "the hook's own refusal is in details.text: {body}"
            );
            assert_eq!(config_version(&s), version, "a refused open committed");

            assert_refused(&s.decide(), 409, "api_usage_error");
            assert_eq!(
                hook.decides_at("/"),
                before + 1,
                "the published hook keeps asking its old URL"
            );
        }

        /// B.4(2): a deleted hook is unbound: the next decisions request reaches the provider and
        /// the hook's far end is not asked again.
        #[test]
        fn a_deleted_hook_is_unbound() {
            let upstream = FarEnd::start(provider);
            let hook = FarEnd::start_tls(reject_409);
            let s = gated("delete-unbinds", &upstream, &hook);
            assert_refused(&s.decide(), 409, "api_usage_error");
            let asked = hook.ops("decide");

            let deleted = s.node.operator("DELETE", "/api/v1/admin/hooks/cell", None);
            assert_eq!(deleted.status, 204, "the hook delete: {}", deleted.text());

            let answer = s.decide();
            assert_eq!(answer.status, 200, "{}", answer.text());
            assert_eq!(upstream.bodies().len(), 1, "the provider was dialled once");
            assert_eq!(hook.ops("decide"), asked, "a deleted hook was asked");
        }
    }

    /// Row 619: a rewrite by a gate named in `decisions.hooks` is the request the provider receives.
    #[test]
    fn a_decisions_hooks_rewrite_alters_the_request_the_provider_receives() {
        let upstream = FarEnd::start(provider);
        let hook = FarEnd::start(rewrite);
        let s = served(
            "rewrite",
            &upstream,
            Some(Cell {
                target: &hook,
                prompt: "rw",
                bound: Bound::Section,
            }),
        );

        let answer = s.decide();

        assert_eq!(answer.status, 200, "{}", answer.text());
        assert!(hook.ops("transform") >= 1, "the rewrite hook was asked");
        let received = upstream.bodies();
        assert_eq!(received.len(), 1, "the provider was dialled once");
        let body = String::from_utf8_lossy(&received[0]);
        assert!(
            body.ends_with(REWRITTEN),
            "the provider received the hook's document, not the caller's: {body}"
        );
    }

    /// Row 621: the control of rows 618-620 on the same fixture: with no hook bound the provider
    /// receives the caller's bytes unchanged and the caller is answered 200.
    #[test]
    fn with_no_hook_bound_the_provider_receives_the_callers_bytes() {
        let upstream = FarEnd::start(provider);
        let s = served("none", &upstream, None);

        let answer = s.decide();

        assert_eq!(answer.status, 200, "{}", answer.text());
        let received = upstream.bodies();
        assert_eq!(received.len(), 1, "the provider was dialled once");
        assert_eq!(
            received[0].as_slice(),
            CALLER,
            "the provider receives the caller's bytes"
        );
    }
}
