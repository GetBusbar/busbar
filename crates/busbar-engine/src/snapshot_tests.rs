// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What a generation refuses to compile rather than serve without: an unresolved credential, a member with no dial
//! origin or no usable trust, a binding nothing answers.

use super::*;
use crate::secrets::SecretCustody;
use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::ChainBytes;
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{Reply, Writer as _};
use busbar_plugin_sdk::secret;

/// A secret source that holds one value, at a reference naming `present`.
struct Vault;

impl Open for Vault {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#);
    }
}

impl busbar_plugin_sdk::Secret for Vault {
    async fn resolve(&self, _h: &'static Host, reference: ChainBytes) -> Result<Reply, Fail> {
        let held = reference.with(|request| request.windows(7).any(|w| w == b"present"));
        if !held {
            return Err(Fail::refused_because(refused::R_NOT_FOUND, "vault text"));
        }
        let mut reply = Reply::new();
        reply
            .put(secret::tag::VALUE, b"s3cret")
            .map_err(Fail::from)?;
        Ok(reply)
    }
}

mod vault_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Secret, Vault, name: "engine-fixture-vault");
}

/// One keyed bearer provider `up`, its secrets served by [`Vault`] as `vault`.
fn keyed(api_key: &str) -> (Settled, SecretCustody) {
    let catalog = "up:\n  protocol: alpha\n  base_url: \"https://up.example\"\n  error_map: {}\n";
    let text = format!(
        "config_version: 1\nsecrets:\n  vault: {{module: engine-fixture-vault}}\nproviders:\n  up:\n    \
         api_key: {api_key}\npools:\n  models:\n    m: {{provider: up}}\n"
    );
    let settled =
        busbar_config::load::read_with(&text, catalog, "providers.yaml".into()).expect("settles");
    let linked = busbar_host::Linked {
        alias: "engine-fixture-vault",
        plugin: &vault_fx::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("the fixture is admitted");
    let outbound = Arc::new(settled.outbound.clone());
    let opening = busbar_host::needs::Opening::network_only(outbound);
    let custody = SecretCustody::open(&[image], &settled, &opening).expect("custody opens");
    (settled, custody)
}

fn bearer_for_alpha() -> Reply {
    let mut d = Reply::new();
    d.put_nested(pt::D_PROTOCOL_AUTH, |w| {
        w.put_text(g::TEXT, "alpha")?;
        w.put_text(g::TEXT, "bearer")?;
        w.put_text(g::TEXT, "{}")
    })
    .expect("fits");
    d
}

fn compile_keyed(api_key: &str) -> Result<Snapshot, Refusal> {
    let (settled, custody) = keyed(api_key);
    let d = bearer_for_alpha();
    Snapshot::compile_with(&settled, None, Records::new(d.as_bytes()), Some(&custody))
}

/// A plane of URL registrations: the `fixtures:` block's `body`.
fn registered(body: &str) -> (Settled, busbar_config::Plane) {
    let settled = busbar_config::load::read(&format!("config_version: 1\nfixtures:\n{body}"))
        .expect("settles");
    let plane = busbar_config::Plane {
        term: "fixtures".to_owned(),
        members: vec!["/*".to_owned()],
        ..busbar_config::Plane::default()
    };
    (settled, plane)
}

fn compile_registered(body: &str) -> Result<Snapshot, Refusal> {
    let (settled, plane) = registered(body);
    Snapshot::compile(&settled, Some(&plane), Records::new(&[]))
}

#[test]
fn a_provider_key_its_secret_module_does_not_resolve_refuses_the_generation() {
    let held = compile_keyed("{module: vault, settings: {path: present}}").expect("compiles");
    let sent = held.members[0].credential.as_ref().map(|s| s.0.as_str());
    assert_eq!(sent, Some("Bearer s3cret"));

    let refused = compile_keyed("{module: vault, settings: {path: gone}}")
        .expect_err("a member is never served without its stated credential");
    assert_eq!(refused.code, 8020, "{}", refused.text);
    assert!(refused.text.contains("provider 'up'"), "{}", refused.text);
    assert!(!refused.text.contains("vault text"), "{}", refused.text);
}

#[test]
fn a_sealed_key_file_nothing_opens_is_refused_and_never_sent() {
    let name = format!("busbar-sealed-key-{}", std::process::id());
    let path = std::env::temp_dir().join(name);
    std::fs::write(&path, "busbar-lift-v1:AAAA").expect("a sealed file");
    let compiled = compile_keyed(&format!("{{file: \"{}\"}}", path.display()));
    let _ = std::fs::remove_file(&path);
    let refused = compiled.expect_err("a sealed envelope is no credential");
    assert_eq!(refused.code, 8020, "{}", refused.text);
}

#[test]
fn a_registration_with_no_dial_origin_or_no_usable_trust_is_refused_by_name() {
    for bad in [
        "{url: \"tool.example/mcp\"}",
        "{url: \"https://tool.example:port/mcp\"}",
        "{url: \"https://tool.example\", tls: {trust: \"no certificate\"}}",
    ] {
        let refused = compile_registered(&format!("  tool: {bad}\n"))
            .expect_err("a configured member never disappears");
        assert!(refused.text.contains("fixtures.tool"), "{}", refused.text);
    }
}

#[test]
fn a_urls_scheme_is_read_in_any_case() {
    let compiled =
        compile_registered("  tool: {url: \"HTTPS://tool.example/mcp\"}\n").expect("compiles");
    let member = &compiled.members[0];
    assert_eq!(
        (member.scheme.as_str(), member.port, member.prefix.as_str()),
        ("https", 443, "/mcp")
    );
}

#[test]
fn a_refused_url_is_shown_without_the_password_in_it() {
    for url in [
        "https://svc:s3cret@tool.example/v1",
        "https://svc:s3/cret@tool.example",
        "svc:s3cret@tool.example",
    ] {
        let refused = compile_registered(&format!("  tool: {{url: \"{url}\"}}\n"))
            .expect_err("a URL holds no credential");
        assert!(refused.text.contains("fixtures.tool"), "{}", refused.text);
        assert!(!refused.text.contains("s3"), "{}", refused.text);
    }
}

#[test]
fn a_media_listener_with_a_port_refuses_the_plane() {
    let (settled, plane) =
        registered("  routes:\n    \"2\": {media: {listen: \"203.0.113.5:4000\"}}\n");
    let mut d = Reply::new();
    d.put_pod_tail(
        pt::D_ROUTE,
        &RouteRec {
            route: 2,
            methods: 1 << 2,
            flags: 0,
            auth: 0,
        },
        b"/calls",
    )
    .expect("fits");
    let refused = Snapshot::compile(&settled, Some(&plane), Records::new(d.as_bytes()))
        .expect_err("never bound to loopback instead");
    assert!(
        refused.text.contains("fixtures.routes.2.media.listen"),
        "{}",
        refused.text
    );
}

#[test]
fn a_registration_whose_auth_word_nothing_answers_is_refused() {
    let (settled, plane) =
        registered("  tool: {url: \"https://tool.example\", auth: corp-ouath}\n");
    let snapshot = Snapshot::compile(&settled, Some(&plane), Records::new(&[])).expect("compiles");
    let refused = judge_bindings(&[], &settled, &snapshot);
    assert!(
        refused
            .iter()
            .any(|r| r.contains("fixtures.tool") && r.contains("corp-ouath")),
        "{refused:?}"
    );
}

/// A renewal whose caller goes away while the source hangs still ends in a recorded miss: the second revokes.
#[cfg(unix)]
#[tokio::test]
async fn a_renewal_outlives_the_request_that_started_it() {
    let name = format!("busbar-lease-pipe-{}", std::process::id());
    let pipe = std::env::temp_dir().join(name);
    let _ = std::fs::remove_file(&pipe);
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.expect("mkfifo runs").success());
    let lease = Arc::new(BearerLease::new(
        CfgKey::File(pipe.clone()),
        None,
        Duration::ZERO,
        Some(Secret("Bearer stale".into())),
    ));
    let mut missed = Vec::new();
    for _ in 0..2 {
        // The read blocks until the pipe is opened to write; the request does not wait for it.
        let gone = tokio::time::timeout(Duration::from_millis(50), lease.resolve_async("m")).await;
        assert!(gone.is_err(), "the source hangs");
        let writer = pipe.clone();
        tokio::task::spawn_blocking(move || {
            drop(std::fs::OpenOptions::new().write(true).open(writer));
        })
        .await
        .expect("the source answers: empty");
        for _ in 0..200 {
            if lease.refresh.try_lock().is_ok() && crate::lock_of(&lease.state).2 > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        missed.push(crate::lock_of(&lease.state).2);
    }
    let _ = std::fs::remove_file(&pipe);
    assert_eq!(missed, [1, 2], "each renewal is counted");
    assert!(crate::lock_of(&lease.state).0.is_none(), "revoked");
}

/// An outbound auth whose CHECK refuses every binding with no token endpoint.
struct Picky;

impl Open for Picky {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        if config.windows(9).any(|w| w == b"token_url") {
            return Ok(());
        }
        Err(Fail::refused_because(refused::R_INVALID, "no endpoint"))
    }
    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#);
        d.methods(busbar_plugin_sdk::auth::M_OUTBOUND);
        d.item_text(OUTBOUND_STYLE, "fixture-picky");
    }
}

impl busbar_plugin_sdk::Auth for Picky {}

mod picky_fx {
    use super::*;
    busbar_plugin_sdk::plugin!(Auth, Picky, name: "engine-fixture-picky");
}

#[test]
fn validate_reports_a_styled_binding_its_plugin_refuses() {
    let linked = busbar_host::Linked {
        alias: "engine-fixture-picky",
        plugin: &picky_fx::PLUGIN,
    };
    let images = [busbar_host::admit(linked, 0).expect("the fixture is admitted")];
    let judged = |extra: &str| {
        let settled = busbar_config::load::read(&format!(
            "config_version: 1\nproviders:\n  up:\n    protocol: alpha\n    \
             base_url: \"https://up.example\"\n    auth: fixture-picky\n{extra}"
        ))
        .expect("settles");
        judge_styled(&images, &settled)
    };
    let refused = judged("");
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert!(
        refused[0].contains("provider 'up'") && refused[0].contains("no endpoint"),
        "{refused:?}"
    );
    let fine = judged("    token_url: \"https://idp.example/token\"\n");
    assert_eq!(fine, Vec::<String>::new());
}
