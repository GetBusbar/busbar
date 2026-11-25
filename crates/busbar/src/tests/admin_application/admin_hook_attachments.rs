// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ADMIN-API-1.6 section 8 over the real root: `PUT|DELETE /hooks/{name}/attachments/{target}`
//! edit the attach lists as durable document edits, and `HookView.attachments` reads them back.

use std::collections::HashSet;

use busbar_contract::json;

const CHILD: &str = "BUSBAR_ADMIN_HOOK_ATTACH_CHILD";
const WITNESS: &str = "actual root hook attachment assertions completed";

struct Served {
    addr: std::net::SocketAddr,
    handle: tokio::task::JoinHandle<()>,
    /// The served deployment's owners, kept for as long as it serves.
    _kept: crate::distribution::rig::native_admin::Kept,
    dir: std::path::PathBuf,
    client: reqwest::Client,
}

impl Served {
    fn url(&self, path: &str) -> String {
        format!("http://{}/api/v1/admin{path}", self.addr)
    }
    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .get(self.url(path))
            .header("authorization", "Bearer admintok")
    }
    fn send(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, self.url(path))
            .header("authorization", "Bearer admintok")
            .header("content-type", "application/json")
    }
    async fn register(&self, name: &str) {
        let made = self
            .send(reqwest::Method::POST, "/hooks")
            .body(
                json::json!({"name": name, "config": {"kind": "tap", "module": "webrequest", "settings": {"url": "https://127.0.0.1:1/"}}})
                    .to_string(),
            )
            .send()
            .await
            .unwrap();
        let status = made.status();
        assert!(
            status.is_success(),
            "register {name}: {status}: {:?}",
            made.text().await
        );
    }
    async fn attach(&self, name: &str, target: &str, position: json::Value) -> reqwest::Response {
        self.send(
            reqwest::Method::PUT,
            &format!("/hooks/{name}/attachments/{target}"),
        )
        .body(json::json!({ "position": position }).to_string())
        .send()
        .await
        .unwrap()
    }
    async fn attachments(&self, name: &str) -> json::Value {
        let view = self
            .get(&format!("/hooks/{name}"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let view = json::parse_value(&view).unwrap();
        view["attachments"].clone()
    }
    fn finish(self) {
        self.handle.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn serve(name: &str, require_if_match: bool) -> Served {
    busbar_kernel::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (module, directory, settings) = crate::distribution::rig::actual_store(name);
    let signing_key = directory.join("signing-key");
    let operator_token = directory.join("operator-token");
    // The hooks the document names run on the actual signed webrequest hook image.
    let hook_path = std::path::PathBuf::from(
        std::env::var_os("BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB")
            .expect("BUSBAR_TEST_HOOK_WEBREQUEST_CDYLIB names the actual webrequest hook image"),
    );
    let hook_manifest = crate::root::test_plugins::native_manifest(
        "hook",
        &hook_path,
        crate::root::test_plugins::FIXTURE_PUBLISHER,
    );
    let hook_archive = crate::root::test_plugins::signed(
        &crate::dist_root_install::release_key(),
        hook_manifest,
        &std::fs::read(&hook_path).expect("the actual hook image reads"),
    );
    std::fs::write(directory.join("hook.tar.gz"), hook_archive)
        .expect("stage actual signed hook product");
    std::fs::write(&signing_key, hex::encode([5u8; 32])).unwrap();
    std::fs::write(&operator_token, "admintok").unwrap();
    let operator = crate::distribution::rig::native_admin::bind_operator(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    let mut document = json::json!({
        "providers": {},
        "auth": { "chain": [], "admin_auth": [operator], "signing_key": { "file": signing_key },
                  "require_if_match": require_if_match },
        "store": { "module": module, "settings": settings },
        "listen_insecure_transport": { "accept": ["plaintext"], "reason": "test fixture data listener" },
        "advanced": {  },
        "identity-providers": {},
        "hooks": { "base": { "kind": "tap", "module": "webrequest", "insecure_transport": {"accept": "plaintext", "reason": "test fixture webrequest hook on loopback"}, "settings": {"url": "http://127.0.0.1:1/"} } },
    });
    document["plugins"] = crate::root::test_plugins::config_document(
        &crate::root::test_plugins::trusted_config(&directory),
    );
    document["identity-providers"][operator] = json::json!({
        "module": operator, "settings": { "sha256": crate::root::test_plugins::operator_sha256_of(&operator_token) },
    });
    // The fixture serves the empty data chain as the anonymous caller with no grant (the boot
    // refuses an empty chain); the file a hook write rebuilds from states that same posture.
    let mut file_document = document.clone();
    file_document["auth"]["chain"] = json::json!(["anonymous"]);
    let config_path = directory.join("config.json");
    let providers_path = directory.join("providers.json");
    std::fs::write(&config_path, json::to_vec_pretty(&file_document).unwrap()).unwrap();
    std::fs::write(&providers_path, b"{}").unwrap();
    // The base configuration file defines exactly the `base` hook.
    let served = crate::distribution::rig::native_admin::serve(
        crate::distribution::rig::native_admin::AdminServing::new(
            document,
            crate::root::test_plugins::trusted_config(&directory),
        )
        .base_hooks(HashSet::from(["base".to_string()]))
        .config_paths(Some(config_path), Some(providers_path)),
    )
    .await;
    let (addr, handle, kept) = served.into_parts();
    Served {
        addr,
        handle,
        _kept: kept,
        dir: directory,
        client: reqwest::Client::new(),
    }
}

#[tokio::test]
async fn attach_is_idempotent() {
    isolated!(CHILD, WITNESS, witness = "hook attachment");
    let s = serve("hook-attach-idempotent", false).await;
    s.register("h1").await;
    let first = s.attach("h1", "pools", json::json!("last")).await;
    assert_eq!(first.status().as_u16(), 200, "{:?}", first.text().await);
    let attached = s.attachments("h1").await;
    // Diagnostic: where the running configuration holds the list the attach wrote, so a read-back
    // that misses it names what it should have read.
    let expected = json::json!([{"target": "pools", "instance": null, "position": 0}]);
    if attached != expected {
        let config = s.get("/config").send().await.unwrap().text().await.unwrap();
        let plane = s
            .get("/kinds/llm/instances/llm")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        panic!(
            "the attach wrote /pools/hooks but h1 reads back {attached} (expected {expected})\n  \
             GET /config: {config}\n  GET /kinds/llm/instances/llm: {plane}"
        );
    }
    let before = s.get("/hooks").send().await.unwrap().headers()["etag"]
        .to_str()
        .unwrap()
        .to_string();
    let again = s.attach("h1", "pools", json::json!("last")).await;
    assert_eq!(again.status().as_u16(), 200);
    assert_eq!(
        s.attachments("h1").await,
        attached,
        "a repeat is not a second entry"
    );
    let after = s.get("/hooks").send().await.unwrap().headers()["etag"]
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(
        before, after,
        "an attach that changes nothing publishes nothing"
    );
    s.finish();
    println!("{WITNESS}");
}

#[tokio::test]
async fn detach_observable() {
    isolated!(CHILD, WITNESS, witness = "hook attachment");
    let s = serve("hook-attach-detach", false).await;
    s.register("h1").await;
    s.register("h2").await;
    assert!(s
        .attach("h1", "pools", json::json!("last"))
        .await
        .status()
        .is_success());
    assert!(s
        .attach("h2", "pools", json::json!(0))
        .await
        .status()
        .is_success());
    assert_eq!(
        s.attachments("h1").await,
        json::json!([{"target": "pools", "instance": null, "position": 1}])
    );
    let gone = s
        .send(reqwest::Method::DELETE, "/hooks/h1/attachments/pools")
        .send()
        .await
        .unwrap();
    assert_eq!(gone.status().as_u16(), 200);
    assert_eq!(s.attachments("h1").await, json::json!([]));
    assert_eq!(
        s.attachments("h2").await,
        json::json!([{"target": "pools", "instance": null, "position": 0}])
    );
    let missing = s
        .send(reqwest::Method::DELETE, "/hooks/h1/attachments/pools")
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status().as_u16(), 404);
    s.finish();
    println!("{WITNESS}");
}

/// The fallback plane's walks fire core's every-walk list (`App::global_hooks`, fed by a hook
/// registered `global: true`) and then that plane section's own `hooks` (the list the `pools`
/// attach writes): the read-back of `pools` answers both, in that firing order, never one of the
/// two in place of the other.
#[tokio::test]
async fn a_hook_attached_through_the_overlay_and_one_in_the_section_are_both_read_back() {
    isolated!(CHILD, WITNESS, witness = "hook attachment");
    let s = serve("hook-attach-both-lists", false).await;
    s.register("h1").await;
    let attached = s.attach("h1", "pools", json::json!("last")).await;
    assert_eq!(
        attached.status().as_u16(),
        200,
        "{:?}",
        attached.text().await
    );
    let made = s
        .send(reqwest::Method::POST, "/hooks")
        .body(
            json::json!({"name": "h2", "config": {"kind": "tap", "module": "webrequest", "settings": {"url": "https://127.0.0.1:1/"}, "global": true}})
                .to_string(),
        )
        .send()
        .await
        .unwrap();
    let status = made.status();
    assert!(
        status.is_success(),
        "register global h2: {status}: {:?}",
        made.text().await
    );
    assert_eq!(
        s.attachments("h2").await,
        json::json!([{"target": "pools", "instance": null, "position": 0}]),
        "the every-walk hook fires first on the fallback plane's walks and reads back there"
    );
    assert_eq!(
        s.attachments("h1").await,
        json::json!([{"target": "pools", "instance": null, "position": 1}]),
        "the section's hook still fires, after the every-walk list"
    );
    // A repeat attach of a hook already read back changes nothing.
    let again = s.attach("h1", "pools", json::json!("last")).await;
    assert_eq!(again.status().as_u16(), 200, "{:?}", again.text().await);
    s.finish();
    println!("{WITNESS}");
}

#[tokio::test]
async fn attach_base_defined_409() {
    isolated!(CHILD, WITNESS, witness = "hook attachment");
    let s = serve("hook-attach-base", false).await;
    let refused = s.attach("base", "pools", json::json!("last")).await;
    assert_eq!(refused.status().as_u16(), 409);
    let body = json::parse_value(&refused.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["reason"], "base_defined");
    s.finish();
    println!("{WITNESS}");
}

#[tokio::test]
async fn attach_unconfigured_instance_400() {
    isolated!(CHILD, WITNESS, witness = "hook attachment");
    let s = serve("hook-attach-unconfigured", false).await;
    s.register("h1").await;
    let refused = s.attach("h1", "tools.nowhere", json::json!("last")).await;
    assert_eq!(refused.status().as_u16(), 400);
    let body = json::parse_value(&refused.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["reason"], "invalid_config");
    let no_pool = s.attach("h1", "pools.nowhere", json::json!("last")).await;
    assert_eq!(no_pool.status().as_u16(), 404);
    assert_eq!(s.attachments("h1").await, json::json!([]));
    s.finish();
    println!("{WITNESS}");
}

#[tokio::test]
async fn attach_requires_if_match_when_required() {
    isolated!(CHILD, WITNESS, witness = "hook attachment");
    let s = serve("hook-attach-if-match", true).await;
    let made = s
        .send(reqwest::Method::POST, "/hooks")
        .body(
            json::json!({"name": "h1", "config": {"kind": "tap", "module": "webrequest", "settings": {"url": "https://127.0.0.1:1/"}}})
                .to_string(),
        )
        .send()
        .await
        .unwrap();
    let status = made.status();
    assert!(status.is_success(), "{status}: {:?}", made.text().await);
    let refused = s.attach("h1", "pools", json::json!("last")).await;
    assert_eq!(refused.status().as_u16(), 428);
    let body = json::parse_value(&refused.bytes().await.unwrap()).unwrap();
    assert_eq!(body["error"]["code"], "precondition_required");
    assert_eq!(body["error"]["reason"], "if_match_required");
    let etag = s.get("/hooks").send().await.unwrap().headers()["etag"]
        .to_str()
        .unwrap()
        .to_string();
    let allowed = s
        .send(reqwest::Method::PUT, "/hooks/h1/attachments/pools")
        .header("if-match", etag)
        .body(json::json!({"position": "last"}).to_string())
        .send()
        .await
        .unwrap();
    assert!(allowed.status().is_success(), "{}", allowed.status());
    s.finish();
    println!("{WITNESS}");
}
