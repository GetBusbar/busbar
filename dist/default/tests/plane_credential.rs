// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Load a signed plane archive and exercise delegation over the real data listener.
#![cfg(unix)]

mod common;

use std::path::PathBuf;

use base64::Engine as _;
use busbar_contract::json::JsonValueTrait as _;
use common::chat_spend::{self, http, Gateway};

const REQUEST: &str = r#"{"scopes":{"entry":["read"]},"ttl_secs":300}"#;

struct Node {
    gateway: Gateway,
    directory: PathBuf,
    parent: String,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.gateway.child.kill();
        let _ = self.gateway.child.wait();
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

impl Node {
    fn start(listed: bool) -> Self {
        let data = common::boot::free_port();
        let admin = common::boot::free_port();
        let dir =
            std::env::temp_dir().join(format!("plane-credential-{}-{data}", std::process::id()));
        let plugins = dir.join("plugins");
        std::fs::create_dir_all(&plugins).unwrap();
        busbar_plugin_loader::test_host::needs_dropped_in_plugins(
            "BUSBAR_TEST_PLANE_CREDENTIAL_CDYLIB",
        );
        let library = PathBuf::from(
            std::env::var_os("BUSBAR_TEST_PLANE_CREDENTIAL_CDYLIB")
                .expect("busbar-ci-checks test-libs credential-plane"),
        );
        let manifest =
            common::plugins::native_manifest("plane", &library, common::plugins::FIXTURE_PUBLISHER);
        let archive = plugins.join(format!("{}.tar.gz", manifest.name));
        let signed = common::plugins::signed(
            &common::credentials::harness_release_key(),
            manifest,
            &std::fs::read(library).unwrap(),
        );
        std::fs::write(archive, signed).unwrap();
        let signing = chat_spend::signing_key(&dir);
        let config = dir.join("config.yaml");
        let providers = dir.join("providers.yaml");
        std::fs::write(&providers, "{}\n").unwrap();
        std::fs::write(
            &config,
            format!(
                r#"config_version: 1
listen: "127.0.0.1:{data}"
admin_listen: "127.0.0.1:{admin}"
public_url: "http://127.0.0.1:{data}"
listen_insecure_transport: {{ accept: [plaintext], reason: "loopback fixture" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: "loopback fixture" }}
admin_require_mtls: false
store: {{module: memory}}
plugins: {plugins}
identity-providers:
  admin-tokens:
    module: admin-tokens
    settings: {{sha256: "{sha}"}}
auth:
  chain: [keys, anonymous]
  role_bindings:
    anonymous:
      "*": {{allowed_credentialproof: ["read"], allowed_pools: []}}
  admin_auth: [admin-tokens]
  signing_key: {{file: "{signing}"}}
  policy:
    delegated_mint:
      enabled: true
      principals: {{labels: {{team: fixture}}}}
      instances: {instances}
      max_depth: 2
      max_ttl: 10m
providers: {{}}
credentialproof: {{}}
"#,
                plugins = common::plugins::trusted_config_document(&plugins),
                sha = common::plugins::sha256(chat_spend::ADMIN_TOKEN.as_bytes()),
                signing = signing.display(),
                instances = if listed {
                    "{credentialproof: {}}"
                } else {
                    "{}"
                }
            ),
        )
        .unwrap();
        let mut gateway = Gateway::spawn(
            &dir,
            &config,
            &providers,
            data,
            admin,
            &[
                ("RUST_LOG", "info"),
                (
                    common::credentials::HARNESS_FIRST_PARTY_KEY_ENV,
                    &common::credentials::harness_release_key_hex(),
                ),
            ],
        );
        gateway.ready().expect("credential fixture node boots");
        let (status, json) = gateway.admin("POST", "/api/v1/admin/keys", Some(r#"{"name":"parent","allowed_credentialproof":["read","write"],"allowed_pools":["*"],"labels":{"team":"fixture"}}"#));
        assert!(status < 300, "parent mint HTTP {status}");
        let body = busbar_contract::json::parse_value(json.as_bytes()).unwrap();
        let parent = body["token"].as_str().unwrap().to_owned();
        Self {
            gateway,
            directory: dir,
            parent,
        }
    }
    fn call(&self, path: &str, bearer: Option<&str>, body: &str) -> (u16, String) {
        http(self.gateway.data, "POST", path, bearer, Some(body))
    }

    fn expect_denied(&self, path: &str, bearer: Option<&str>, argument: &str) {
        let (status, body) = self.call(path, bearer, argument);
        assert_eq!(status, 403);
        assert_eq!(body, "credential denied");
    }
}

#[test]
fn loaded_plane_mints_narrows_and_revokes() {
    let node = Node::start(true);
    let parent = Some(node.parent.as_str());
    let (status, body) = node.call("/proof/mint", parent, REQUEST);
    assert_eq!(status, 200);
    let (id, token) = body.split_once('\n').expect("mint returns id and token");
    assert!(id.starts_with("dt_"));
    let payload = token
        .strip_prefix("bbd_")
        .unwrap()
        .split_once('.')
        .unwrap()
        .0;
    let claims = busbar_contract::json::parse_value(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["via"], "plugin:credentialproof");
    assert_eq!(
        claims["sc"],
        busbar_contract::json::json!({"entry":["read"]})
    );
    assert_eq!(
        node.call("/proof/read", Some(token), ""),
        (200, "admitted".into())
    );
    assert_eq!(
        node.call("/proof/write", Some(token), ""),
        (403, "scope denied".into())
    );
    assert_eq!(node.call("/proof/write", parent, "").0, 200);
    let widened = r#"{"scopes":{"entry":["write"]},"ttl_secs":60}"#;
    node.expect_denied("/proof/mint", Some(token), widened);
    let foreign_kind = r#"{"scopes":{"pool":["one"]},"ttl_secs":60}"#;
    node.expect_denied("/proof/mint", parent, foreign_kind);
    let (status, sibling) = node.call("/proof/mint", parent, REQUEST);
    assert_eq!(status, 200);
    let (sibling_id, sibling_token) = sibling.split_once('\n').expect("sibling mint");
    assert_eq!(node.call("/proof/revoke", Some(token), sibling_id).0, 404);
    assert_eq!(node.call("/proof/revoke", parent, id).0, 204);
    assert_eq!(node.call("/proof/read", Some(token), "").0, 401);
    assert_eq!(node.call("/proof/read", Some(sibling_token), "").0, 200);
    assert_eq!(node.call("/proof/read", parent, "").0, 200);
}

#[test]
fn unlisted_instance_is_denied() {
    let node = Node::start(false);
    node.expect_denied("/proof/mint", Some(&node.parent), REQUEST);
    node.expect_denied("/proof/revoke", Some(&node.parent), "unknown");
}

#[test]
fn unbound_unit_is_denied_even_with_a_verified_parent() {
    let node = Node::start(true);
    node.expect_denied("/proof/unbound", Some(&node.parent), REQUEST);
}

#[test]
fn anonymous_request_is_denied() {
    let node = Node::start(true);
    assert_eq!(node.call("/proof/read", None, ""), (200, "admitted".into()));
    node.expect_denied("/proof/mint", None, REQUEST);
    node.expect_denied("/proof/revoke", None, "unknown");
}
