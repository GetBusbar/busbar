// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! UD-74 (D117) through the real binary: a 1.5.5 provider whose `base_url` carries a userinfo
//! (`http://user:password@host`) and no `api_key` sent that userinfo as
//! `authorization: Basic base64(user:password)` (reqwest). The first boot's upgrade strips it from
//! the URL (1.6.0 refuses a credential in a provider URL), binds the provider to the auth-header
//! instance `identity-providers.<p>-basic` of style `basic` with the password lifted to a 0600 file
//! referenced as `{file: ...}`, and the upgraded node opens that instance and keeps presenting the
//! same header to the upstream: the chat call answers and the upstream saw exactly that header.
//! The password is never written into config.yaml.

#![cfg(unix)]
#![cfg(linked_section_pools)]

use crate::common;

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use busbar_contract::json::{self, JsonValueTrait as _};
use busbar_contract::yaml::prelude::{Value, ValueExt as _};

const USER: &str = "alice";
const PASSWORD: &str = "s3cret-P4ss";
/// `Basic base64("alice:s3cret-P4ss")` (RFC 7617), derived here rather than written out.
fn basic() -> String {
    use base64::Engine as _;
    let pair = format!("{USER}:{PASSWORD}");
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(pair)
    )
}

fn workdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "busbar-1-5-5-userinfo-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos())
    ));
    std::fs::create_dir_all(&dir).expect("the deployment's directory");
    dir
}

/// A mock OpenAI Chat upstream; every `authorization` header a chat completion carried is kept.
fn upstream() -> (u16, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the mock upstream");
    let port = listener.local_addr().expect("its address").port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let kept = seen.clone();
    let body = json::json!({
        "id": "chatcmpl-userinfo", "object": "chat.completion", "created": 1,
        "model": "test-model",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
    });
    std::thread::spawn(move || {
        for conn in listener.incoming() {
            let Ok(mut conn) = conn else { continue };
            let (kept, body) = (kept.clone(), body.clone());
            std::thread::spawn(move || {
                let Some((head, _)) = common::upstream::read_request(&mut conn) else {
                    return;
                };
                if head.contains("chat/completions") {
                    let authorization = head.lines().find_map(|line| {
                        let (key, value) = line.split_once(':')?;
                        key.trim()
                            .eq_ignore_ascii_case("authorization")
                            .then(|| value.trim().to_owned())
                    });
                    kept.lock()
                        .expect("the kept headers")
                        .push(authorization.unwrap_or_default());
                }
                common::upstream::respond(&mut conn, 200, &body);
            });
        }
    });
    (port, seen)
}

/// The 1.5.5 document: the operator token by reference, one provider whose `base_url` carries
/// `user:password@` and no `api_key`, its model at the root and a pool over it.
fn config_1_5_5(data: u16, admin: u16, signing: &str, upstream: u16) -> String {
    format!(
        "listen: \"127.0.0.1:{data}\"
admin_listen: \"127.0.0.1:{admin}\"
listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_listen_insecure_transport: {{ accept: [plaintext], reason: \"loopback test node\" }}
admin_require_mtls: false
store: {{ module: memory }}
identity-providers:
  admin-tokens:
    module: admin-tokens
    token: {{ env: BUSBAR_ADMIN_TOKEN }}
auth:
  chain: [keys]
  signing_key: {{ file: \"{signing}\" }}
  admin_auth: [admin-tokens]
providers:
  mock:
    base_url: \"http://{USER}:{PASSWORD}@127.0.0.1:{upstream}\"
models:
  test-model:
    provider: mock
pools:
  userinfo:
    members:
      - {{ model: test-model }}
"
    )
}

#[test]
fn a_1_5_5_provider_url_userinfo_boots_migrated_and_presents_the_same_basic_header() {
    let dir = workdir();
    let (data, admin) = (common::boot::free_port(), common::boot::free_port());
    let signing = common::chat_spend::signing_key(&dir);
    let (port, seen) = upstream();
    let config = dir.join("config.yaml");
    std::fs::write(
        &config,
        config_1_5_5(data, admin, &signing.display().to_string(), port),
    )
    .expect("write config.yaml");
    let providers = dir.join("providers.yaml");
    // `error_map` is required on a written catalog entry (the plane's provider schema).
    std::fs::write(
        &providers,
        format!(
            "mock:\n  protocol: openai\n  base_url: \"http://127.0.0.1:{port}\"\n  \
             error_map: {{}}\n"
        ),
    )
    .expect("write providers.yaml");
    let mut gateway =
        common::chat_spend::Gateway::spawn(&dir, &config, &providers, data, admin, &[]);
    let log = gateway.log.clone();
    let _dump = common::boot::DumpOnPanic(&log);
    gateway.ready().unwrap_or_else(|log| {
        panic!(
            "the 1.5.5 document boots migrated past the provider catalog; config.yaml:\n{}\nlog:\n{log}",
            std::fs::read_to_string(&config).unwrap_or_default()
        )
    });

    // The upgraded document: stamped, the URL without its userinfo, the provider bound to the
    // basic instance, whose password is a file reference and never the password itself.
    let migrated = std::fs::read_to_string(&config).expect("config.yaml");
    let doc: Value = busbar_contract::yaml::from_str(&migrated).expect("the migrated YAML");
    assert!(
        doc.get("config_version").is_some(),
        "the first boot stamped the migrated document:\n{migrated}"
    );
    assert!(
        !migrated.contains(PASSWORD),
        "the password is never written into config.yaml:\n{migrated}"
    );
    let mock = doc.at("providers").at("mock");
    assert_eq!(
        mock.at("base_url").as_str(),
        Some(format!("http://127.0.0.1:{port}").as_str()),
        "the userinfo is stripped from the URL:\n{migrated}"
    );
    assert_eq!(
        mock.at("auth").as_str(),
        Some("mock-basic"),
        "the provider names its basic instance:\n{migrated}"
    );
    let instance = doc.at("identity-providers").at("mock-basic");
    assert_eq!(
        instance.at("module").as_str(),
        Some("auth-header"),
        "{migrated}"
    );
    assert_eq!(
        instance.at("settings").at("style").as_str(),
        Some("basic"),
        "{migrated}"
    );
    assert_eq!(
        instance.at("settings").at("settings").at("user").as_str(),
        Some(USER),
        "{migrated}"
    );
    let file = instance
        .at("settings")
        .at("credential")
        .at("file")
        .as_str()
        .unwrap_or_else(|| panic!("the credential is a file reference:\n{migrated}"));
    // The lifted password is sealed at rest with the deployment recovery key (aee062fd): the file never
    // holds the literal, and the product's own open restores exactly the URL's password from it.
    let sealed = std::fs::read(file).expect("the lifted secret file");
    assert!(
        sealed.starts_with(b"busbar-lift-v1:v1:aead:"),
        "the lifted secret file is sealed: {}",
        String::from_utf8_lossy(&sealed)
    );
    assert!(
        !sealed
            .windows(PASSWORD.len())
            .any(|window| window == PASSWORD.as_bytes()),
        "the lifted secret file never holds the password in the clear"
    );
    let opened = busbar_kernel::governance::at_rest::lifted::open(
        std::path::Path::new(file),
        &sealed,
        &common::boot::recovery_key(),
    )
    .expect("the sealed secret opens with the deployment recovery key");
    assert!(
        opened.as_bytes() == PASSWORD.as_bytes(),
        "the file holds exactly the URL's password, sealed"
    );
    assert_eq!(
        std::fs::metadata(file)
            .expect("the lifted secret file")
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "the lifted secret is owner-only"
    );

    // One chat call: it answers, and the upstream saw exactly the header 1.5.5 sent.
    let (status, minted) = gateway.admin(
        "POST",
        "/api/v1/admin/keys",
        Some(r#"{"name":"userinfo","allowed_pools":["*"]}"#),
    );
    assert!(status < 300, "mint a key: {status} {minted}");
    let token = json::parse_value(minted.as_bytes()).expect("the minted key is JSON")["token"]
        .as_str()
        .unwrap_or_else(|| panic!("the admin API mints a key: {minted}"))
        .to_owned();
    let (status, answer) = common::chat_spend::http(
        data,
        "POST",
        "/v1/chat/completions",
        Some(&token),
        Some(r#"{"model":"userinfo","messages":[{"role":"user","content":"hi"}]}"#),
    );
    assert_eq!(
        status,
        200,
        "the chat call through the basic binding: {answer}\nlog:\n{}",
        gateway.log()
    );
    assert_eq!(
        *seen.lock().expect("the kept headers"),
        [basic()],
        "the upstream saw the 1.5.5 header once, from the basic instance"
    );
    drop(gateway);
    let _ = std::fs::remove_dir_all(&dir);
}
