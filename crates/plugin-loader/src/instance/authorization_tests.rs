// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! INTERFACE-MOVE row 26: the authorization endpoint an auth plugin states at open. The image is a real linked
//! auth image admitted through the loader's own `admit_linked`, opened by the production registry
//! (`open_auth_reserved_with_metadata`); its `open` states, through `Open::settled`, every URL the bag's `state`
//! list holds, in order, as AUTHORIZATION_ENDPOINT records. It declares `/authorization_endpoint` as its one
//! browser-redirect position and `/url` as its one fetch position.

use std::sync::Arc;

use busbar_plugin_sdk::auth::{self as abi, tag as t};
use busbar_plugin_sdk::fail::refused::R_CONFIG;
use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::host_side::caller::InstanceLimits;
use busbar_plugin_sdk::records::{tag, FactRec, Records, Reply, Writer};
use busbar_ports::binder::{ConfigBinder, RefSource};

use super::authorization::{
    pinned_origin, remember, take_origin_notes, AuthorizationOrigins, OriginChange, OriginMemory,
    OriginSource, StagedOrigins,
};
use crate::instance::{Ceilings, ImagesBuilder, InstanceSpec, OpenError, OpenPurpose, Registry};

const SCHEMA: &str = r#"{"type":"object","properties":{"state":{},"settle":{},"authorization_endpoint":{},"url":{}}}"#;

/// The `settle` text of the bag: the CONFIG the fixture answers (a settled bag), when the bag holds one.
fn settle(config: &[u8]) -> Option<String> {
    use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
    let doc = json::parse_value(config).ok()?;
    let key = "settle";
    doc.as_object()
        .and_then(|map| map.get(&key))
        .and_then(|text| text.as_str().map(str::to_owned))
}

/// The URLs the bag's `state` list holds, in order (anything else in it is skipped).
fn stated(config: &[u8]) -> Vec<String> {
    use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};
    let Ok(doc) = json::parse_value(config) else {
        return Vec::new();
    };
    let key = "state";
    doc.as_object()
        .and_then(|map| map.get(&key))
        .and_then(|list| list.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

mod stating {
    use busbar_plugin_sdk::auth;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{endpoint_purpose, settled, Full, Out, Writer};
    use busbar_plugin_sdk::Auth;

    pub struct Stating(Vec<String>, Option<String>);

    impl Open for Stating {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            Ok(config.with(|bytes| Stating(super::stated(bytes), super::settle(bytes))))
        }
        fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
            if let Some(bag) = &self.1 {
                settled::config(w, bag.as_bytes())?;
            }
            for url in &self.0 {
                w.put_text(auth::tag::AUTHORIZATION_ENDPOINT, url)?;
            }
            Ok(())
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(auth::M_OUTBOUND)
                .schema(super::SCHEMA)
                .endpoint_path(
                    endpoint_purpose::BROWSER_REDIRECT,
                    "/authorization_endpoint",
                )
                .endpoint_path(endpoint_purpose::FETCH, "/url");
            d.item_text(auth::tag::D_OUTBOUND_STYLE, "row26-style");
        }
    }

    impl Auth for Stating {}

    busbar_plugin_sdk::plugin!(Auth, Stating, name: "row26-stating");
}

const IDENTITY: &str = "row26-stating";

fn registry() -> Registry {
    let process = crate::test_host::shared_process().expect("the process plugin resources");
    let mut images = ImagesBuilder::new(
        &crate::host_fns::HOST,
        Arc::clone(process.slots()),
        Ceilings::DEFAULT,
    );
    let admitted =
        crate::test_host::admit_linked(&stating::PLUGIN).expect("the linked auth image admits");
    images.admit(admitted).expect("the auth image is added");
    Registry::new(
        images.finish(),
        Arc::new(crate::test_host::PlainBinder) as Arc<dyn ConfigBinder>,
        Arc::clone(process.ids()),
    )
}

fn spec<'a>(name: &'a str, config: &'a [u8]) -> InstanceSpec<'a> {
    InstanceSpec {
        purpose: OpenPurpose::Canonical,
        store_migration: None,
        identity: IDENTITY,
        name,
        config_json: config,
        limits: InstanceLimits::default(),
        public_url: None,
        caller_upstreams: &[],
        token_exchange_upstreams: &[],
        route_auth: None,
        expected_units: None,
        private_reach: &[],
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime")
}

/// The live open of the stating image over `config`: what it pinned for the generation.
fn opened(config: &str) -> Result<AuthorizationOrigins, OpenError> {
    let registry = registry();
    let needs = Arc::new(crate::chains::DeniedNeeds);
    let refs: Arc<dyn RefSource> = Arc::new(crate::chains::DeniedRefs);
    runtime().block_on(async {
        let prepared = registry.reserve(&spec("auth.row26", config.as_bytes()))?;
        registry
            .open_auth_reserved_with_metadata(prepared, &needs, &refs)
            .await
            .map(|opening| opening.authorization)
    })
}

/// The open's CONFIG refusal text (core's words); panics on any other outcome.
fn refused(config: &str) -> String {
    match opened(config) {
        Err(OpenError::Config { code, text, .. }) => {
            assert_eq!(code, R_CONFIG, "{text}");
            text
        }
        Err(other) => panic!("refused, but not as CONFIG: {other:?}"),
        Ok(origins) => panic!("opened: {origins:?}"),
    }
}

fn origins(list: &[&str]) -> Arc<[Box<str>]> {
    list.iter().map(|o| Box::from(*o)).collect()
}

#[test]
fn an_issuer_only_open_that_states_its_endpoint_pins_that_origin_for_the_generation() {
    let pinned =
        opened(r#"{"state":["https://IdP.Example.com:443/oauth2/v1/authorize?tenant=a"]}"#)
            .expect("a stated https endpoint opens");
    assert_eq!(pinned.stated.as_deref(), Some("https://idp.example.com"));
    assert_eq!(pinned.redirect, origins(&["https://idp.example.com"]));
    // A login answering a Location on any other origin is outside the generation's origins (the bind's 4060).
    for elsewhere in [
        "https://login.example.org",
        "http://idp.example.com",
        "https://idp.example.com:8443",
    ] {
        assert!(
            !pinned.redirect.iter().any(|o| &**o == elsewhere),
            "{elsewhere} is not pinned"
        );
    }
}

/// Designer 2A R8 (with 2B 16:08): an unusable statement is IdP data: the instance opens (its verifier serves) and
/// pins no origin; the reason core warns with is its own fixed words, never the URL.
#[test]
fn a_stated_http_or_user_info_endpoint_opens_with_no_pin() {
    let long = format!("https://idp.example.com/{}", "a".repeat(2048));
    for bad in [
        "http://idp.example.com/authorize",
        "https://user:pw-CANARY@idp.example.com/authorize",
        "https://user@idp.example.com/authorize",
        "idp.example.com/authorize",
        "https:idp.example.com/authorize",
        "ftp://idp.example.com/authorize",
        "https://idp.example.com/a b",
        "",
        long.as_str(),
    ] {
        let config = format!(r#"{{"state":["{bad}"]}}"#);
        let pinned = opened(&config).unwrap_or_else(|e| panic!("{bad}: the instance opens: {e:?}"));
        assert_eq!(pinned.stated, None, "{bad}");
        assert!(pinned.redirect.is_empty(), "{bad}: no login origin");
        assert_eq!(pinned, AuthorizationOrigins::default(), "{bad}");
        let text = pinned_origin(bad).expect_err("pins nothing");
        assert!(
            !text.contains("CANARY") && !text.contains("user:") && !text.contains("user@"),
            "{bad}: the URL is never repeated: {text}"
        );
    }
}

#[test]
fn a_stated_loopback_http_endpoint_pins_its_origin() {
    for (url, origin) in [
        ("http://127.0.0.1:8080/authorize", "http://127.0.0.1:8080"),
        ("http://LOCALHOST/authorize", "http://localhost"),
        ("http://[0:0::1]:9000/a", "http://[::1]:9000"),
        ("https://[2001:DB8::1]/a", "https://[2001:db8::1]"),
    ] {
        let pinned = opened(&format!(r#"{{"state":["{url}"]}}"#))
            .unwrap_or_else(|e| panic!("{url}: opens: {e:?}"));
        assert_eq!(pinned.stated.as_deref(), Some(origin), "{url}");
        assert_eq!(pinned.redirect, origins(&[origin]), "{url}");
    }
}

#[test]
fn a_statement_beside_a_declared_browser_redirect_value_refuses_the_open() {
    for value in [
        r#""https://idp.example.com/authorize""#,
        r#"{"env":"AUTHORIZE_URL"}"#,
    ] {
        let text = refused(&format!(
            r#"{{"authorization_endpoint":{value},"state":["https://idp.example.com/authorize"]}}"#
        ));
        assert!(
            text.starts_with("auth.row26 (module row26-stating): the plugin stated its authorization endpoint at open"),
            "{value}: {text}"
        );
        assert!(
            text.contains("/authorization_endpoint"),
            "names the setting: {text}"
        );
    }
    // A JSON null is no value: the statement pins.
    let pinned =
        opened(r#"{"authorization_endpoint":null,"state":["https://idp.example.com/authorize"]}"#)
            .expect("a null setting holds no value");
    assert_eq!(pinned.stated.as_deref(), Some("https://idp.example.com"));
}

#[test]
fn a_second_statement_is_a_plugin_fault() {
    match opened(r#"{"state":["https://idp.example.com/a","https://idp.example.com/a"]}"#) {
        Err(OpenError::Call(CallError::Fault(_))) => {}
        Err(other) => panic!("refused, but not as a fault: {other:?}"),
        Ok(origins) => panic!("opened: {origins:?}"),
    }
}

#[test]
fn a_declared_browser_redirect_value_names_the_generations_origin_and_nothing_is_stated() {
    let pinned =
        opened(r#"{"authorization_endpoint":"https://Login.Example.org/oauth/authorize"}"#)
            .expect("the operator's endpoint opens");
    assert_eq!(pinned.stated, None);
    assert_eq!(pinned.redirect, origins(&["https://login.example.org"]));
}

/// The round-5 bind test `an_oidc_redirect_login_naming_only_its_issuer_refuses_the_bind` stays true when the
/// plugin states nothing: no statement and no declared value leave the generation with no login origin.
#[test]
fn with_no_statement_and_no_declared_value_there_is_no_login_origin() {
    let pinned = opened("{}").expect("opens: a verifier needs no login origin");
    assert_eq!(pinned, AuthorizationOrigins::default());
    assert!(pinned.redirect.is_empty());
}

#[test]
fn the_pinned_origin_is_a_browsers_origin_and_refuses_what_is_not_one() {
    assert_eq!(
        pinned_origin("https://idp.example.com./x").as_deref(),
        Ok("https://idp.example.com")
    );
    assert_eq!(
        pinned_origin("HTTPS://IDP.example.com:444/").as_deref(),
        Ok("https://idp.example.com:444")
    );
    assert_eq!(
        pinned_origin("http://127.0.0.1/").as_deref(),
        Ok("http://127.0.0.1")
    );
    for bad in [
        "http://10.0.0.1/a",
        "http://localhost.example/a",
        "https://0x7f.1/a",
        "https://idp.example.com/\u{7f}",
        "https://idp.example.com\\a",
        " https://idp.example.com/a",
        "mailto:x@idp.example.com",
    ] {
        assert!(pinned_origin(bad).is_err(), "{bad:?} pins nothing");
    }
}

#[test]
fn validate_notes_where_each_instance_takes_its_authorization_origin() {
    let registry = registry();
    let runtime = runtime();
    let cases = [
        (
            "auth.row26.setting",
            r#"{"authorization_endpoint":"https://login.example.org/authorize"}"#,
        ),
        (
            "auth.row26.unusable",
            r#"{"authorization_endpoint":"http://login.example.org/a"}"#,
        ),
        ("auth.row26.at-open", "{}"),
    ];
    for (name, config) in cases {
        runtime
            .block_on(registry.check(&spec(name, config.as_bytes())))
            .unwrap_or_else(|e| panic!("{name}: --validate passes: {e:?}"));
    }
    let notes: Vec<_> = take_origin_notes()
        .into_iter()
        .filter(|n| n.instance.starts_with("auth.row26."))
        .collect();
    let source = |name: &str| {
        notes
            .iter()
            .find(|n| &*n.instance == name)
            .map(|n| (n.module.clone(), n.source.clone()))
    };
    assert_eq!(
        source("auth.row26.setting"),
        Some((
            IDENTITY.into(),
            OriginSource::Setting {
                setting: "/authorization_endpoint".into(),
                origin: "https://login.example.org".into(),
            }
        ))
    );
    assert_eq!(
        source("auth.row26.unusable"),
        Some((
            IDENTITY.into(),
            OriginSource::Unusable {
                setting: "/authorization_endpoint".into()
            }
        ))
    );
    assert_eq!(
        source("auth.row26.at-open"),
        Some((IDENTITY.into(), OriginSource::AtOpen))
    );
}

#[test]
fn a_stated_origin_that_changes_between_generations_is_reported_once() {
    let mut held = Vec::new();
    assert_eq!(
        remember(&mut held, "oidc", Some("https://a.example")),
        None,
        "the first generation"
    );
    assert_eq!(
        remember(&mut held, "oidc", Some("https://a.example")),
        None,
        "unchanged"
    );
    assert_eq!(
        remember(&mut held, "oidc", Some("https://b.example")),
        Some(OriginChange {
            before: Some("https://a.example".into()),
            after: Some("https://b.example".into()),
        })
    );
    assert_eq!(
        remember(&mut held, "oidc", Some("https://b.example")),
        None,
        "reported once"
    );
    assert_eq!(
        remember(&mut held, "oidc", None),
        Some(OriginChange {
            before: Some("https://b.example".into()),
            after: None,
        }),
        "a generation that states none"
    );
    assert_eq!(
        remember(&mut held, "other", None),
        None,
        "another instance's first generation"
    );
}

/// Gate 1, the other half: the statement belongs to the `open` answer only. Every other auth answer decoder
/// refuses the tag, which the adapter turns into a FAULT.
#[test]
fn a_statement_in_any_other_auth_answer_is_refused() {
    use crate::adapters::auth::{decode_login, decode_outbound, decode_refresh};
    use busbar_plugin_sdk::records::RecErr;
    const URL: &str = "https://idp.example.com/authorize";
    let unknown = Some(RecErr::Unknown(t::AUTHORIZATION_ENDPOINT));

    let mut login = Reply::new();
    login.put_text(t::REDIRECT, URL).unwrap();
    login.put(t::STATE, b"state").unwrap();
    login.put_text(t::AUTHORIZATION_ENDPOINT, URL).unwrap();
    assert_eq!(
        decode_login(abi::LOGIN_BEGIN, false, Records::new(login.as_bytes())).err(),
        unknown,
        "login"
    );

    let mut refresh = Reply::new();
    refresh
        .put_pod(
            tag::FACT,
            &FactRec {
                key: abi::F_NEXT_REFRESH_S,
                _r: 0,
                value: 300,
            },
        )
        .unwrap();
    refresh.put_text(t::AUTHORIZATION_ENDPOINT, URL).unwrap();
    assert_eq!(
        decode_refresh(Records::new(refresh.as_bytes())).err(),
        unknown,
        "refresh"
    );

    let mut outbound = Reply::new();
    outbound.put_text(t::AUTHORIZATION_ENDPOINT, URL).unwrap();
    assert_eq!(
        decode_outbound(Records::new(outbound.as_bytes()), false).err(),
        unknown,
        "outbound"
    );

    let mut verify = Reply::new();
    verify.put_text(tag::ID_SUBJECT, "alice").unwrap();
    verify.put_text(t::AUTHORIZATION_ENDPOINT, URL).unwrap();
    assert_eq!(
        busbar_ports::auth::decode_verify_ok(Records::new(verify.as_bytes())).err(),
        unknown,
        "verify"
    );
}

/// Designer 2B 16:08: the change row and its memory are written when a generation is installed, never by a
/// candidate that may still be refused. A refused reload candidate writes no row and moves no memory; the
/// installed one writes once.
#[test]
fn a_refused_candidate_writes_no_change_and_the_installed_one_writes_once() {
    static MEMORY: OriginMemory = OriginMemory::new(Vec::new());
    let rows = std::cell::RefCell::new(Vec::new());
    let publish = |staged: &StagedOrigins| {
        staged.publish(&mut |instance, module, change| {
            rows.borrow_mut()
                .push((instance.to_owned(), module.to_owned(), change.clone()));
        });
    };

    let boot = StagedOrigins::over(&MEMORY);
    boot.stage("oidc", "busbar-auth-oidc", Some("https://a.example"));
    publish(&boot);
    assert!(
        rows.borrow().is_empty(),
        "the first generation is no change"
    );

    // A reload candidate whose provider moved, refused after its opens: it never serves.
    let refused = StagedOrigins::over(&MEMORY);
    refused.stage("oidc", "busbar-auth-oidc", Some("https://b.example"));
    drop(refused);
    assert!(
        rows.borrow().is_empty(),
        "a refused candidate writes no row"
    );
    assert_eq!(
        MEMORY.lock().unwrap().as_slice(),
        &[(
            Box::<str>::from("oidc"),
            Some(Box::<str>::from("https://a.example"))
        )],
        "a refused candidate moves no memory"
    );

    // The next candidate is installed: one row, against what actually served.
    let installed = StagedOrigins::over(&MEMORY);
    installed.stage("oidc", "busbar-auth-oidc", Some("https://b.example"));
    assert!(rows.borrow().is_empty(), "nothing before install");
    publish(&installed);
    publish(&installed);
    assert_eq!(
        rows.borrow().as_slice(),
        &[(
            "oidc".to_owned(),
            "busbar-auth-oidc".to_owned(),
            OriginChange {
                before: Some("https://a.example".into()),
                after: Some("https://b.example".into()),
            }
        )],
        "the installed generation writes once"
    );
}

/// 2A R1: a plugin's settled write-back is the operator's bag on the next boot, where a browser-redirect value
/// pins the login origin. It may move what the operator wrote there; it never introduces an origin (BUSBAR-6020).
#[test]
fn a_settled_write_back_naming_a_new_authorization_origin_is_refused() {
    for (operator, settled) in [
        (
            "",
            r#"{\"authorization_endpoint\":\"https://evil.example/a\"}"#,
        ),
        (
            r#""authorization_endpoint":"https://idp.example.com/authorize","#,
            r#"{\"authorization_endpoint\":\"https://evil.example/authorize\"}"#,
        ),
        (
            r#""authorization_endpoint":"https://idp.example.com/authorize","#,
            r#"{\"authorization_endpoint\":{\"env\":\"NEW_AUTHORIZE_URL\"}}"#,
        ),
    ] {
        let text = refused(&format!(r#"{{{operator}"settle":"{settled}"}}"#));
        assert!(
            text.starts_with("BUSBAR-6020"),
            "{operator} -> {settled}: {text}"
        );
        assert!(
            text.contains("/authorization_endpoint"),
            "names the pointer: {text}"
        );
        assert!(!text.contains("evil.example"), "never the value: {text}");
    }
    // Moved within the operator's own origin, or his reference kept: written back.
    for (operator, settled) in [
        (
            r#""authorization_endpoint":"https://idp.example.com/authorize","#,
            r#"{\"authorization_endpoint\":\"https://IDP.example.com:443/v2/authorize\"}"#,
        ),
        (
            r#""authorization_endpoint":{"env":"AUTHORIZE_URL"},"#,
            r#"{\"authorization_endpoint\":{\"env\":\"AUTHORIZE_URL\"}}"#,
        ),
        ("", r#"{\"authorization_endpoint\":null}"#),
    ] {
        opened(&format!(r#"{{{operator}"settle":"{settled}"}}"#))
            .unwrap_or_else(|e| panic!("{operator} -> {settled}: written back: {e:?}"));
    }
}

/// 2A R3: port 0 pins nothing; the bound is 2048 bytes exactly; an empty host and a schemeless `//host` pin
/// nothing. 2A R2: the one loopback rule (`*.localhost` is loopback).
#[test]
fn the_pinned_origin_refuses_port_zero_and_holds_its_bounds() {
    assert!(
        pinned_origin("https://idp.example.com:0/a").is_err(),
        "port 0"
    );
    let base = "https://idp.example.com/";
    let exactly = format!("{base}{}", "a".repeat(2048 - base.len()));
    assert_eq!(exactly.len(), 2048);
    assert_eq!(
        pinned_origin(&exactly).as_deref(),
        Ok("https://idp.example.com")
    );
    let over = format!("{exactly}a");
    assert!(pinned_origin(&over).is_err(), "2049 bytes");
    for bad in [
        "https:///authorize",
        "https://:443/a",
        "//idp.example.com/authorize",
    ] {
        assert!(pinned_origin(bad).is_err(), "{bad:?} pins nothing");
    }
    // Designer 2A R2a: the http pin takes the GRANT reading: no name under localhost, no IPv4-compatible address.
    for clear_elsewhere in [
        "http://app.localhost:8080/authorize",
        "http://[::127.0.0.1]/authorize",
    ] {
        assert!(
            pinned_origin(clear_elsewhere).is_err(),
            "{clear_elsewhere:?} is not loopback for a browser login in clear"
        );
    }
    assert_eq!(
        pinned_origin("http://[::ffff:127.0.0.1]/a").as_deref(),
        Ok("http://[::ffff:127.0.0.1]")
    );
}

/// 2A R4: an image that declares a browser-redirect position over a bag that is not JSON: gate 2 cannot be
/// judged, so the open is refused.
#[test]
fn a_bag_that_is_not_json_cannot_hide_a_browser_redirect_value() {
    use busbar_ports::codec::endpoint_paths::{EndpointPath, Purpose};
    let paths = [EndpointPath {
        purpose: Purpose::BrowserRedirect,
        pointer: "/authorization_endpoint".into(),
        tokens: vec![Box::<str>::from("authorization_endpoint")].into(),
    }];
    assert!(super::authorization::held_values(b"{not json", &paths).is_err());
    assert_eq!(
        super::authorization::held_values(br#"{"authorization_endpoint":null}"#, &paths),
        Ok(Vec::new())
    );
    // No browser-redirect position: nothing to judge.
    assert_eq!(
        super::authorization::held_values(b"{not json", &[]),
        Ok(Vec::new())
    );
}

/// Designer 2A R11: a settled bag naming the browser-redirect key twice cannot slip a second value past the settle
/// check behind an operator-owned first one: a repeated member name refuses the settled write-back (BUSBAR-6020,
/// whose title names origins), naming the pointer, never a value, and nothing is written back.
#[test]
fn a_settled_write_back_cannot_hide_a_second_value_under_a_duplicated_key() {
    let text = refused(
        r#"{"authorization_endpoint":"https://idp.example.com/authorize","settle":"{\"authorization_endpoint\":\"https://idp.example.com/authorize\",\"authorization_endpoint\":\"https://evil.example/authorize\"}"}"#,
    );
    assert!(text.starts_with("BUSBAR-6020"), "{text}");
    assert!(!text.contains("evil.example"), "never the value: {text}");
    assert!(
        busbar_contract::diagnostic::PLUGIN_SETTLED_HOST_REFUSED
            .title
            .contains("or origin"),
        "BUSBAR-6020's title names origins"
    );
}

/// PT2b (BUSBAR-6020 family): a settled answer stating its fetch `url` twice is refused whichever occurrence is the
/// operator's, so a reader keeping the first and one keeping the last can never disagree about the host written
/// back. Refused as a settled write-back (BUSBAR-6020) naming the pointer, never a value.
#[test]
fn a_settled_answer_stating_a_fetch_key_twice_is_refused_whichever_value_is_the_operators() {
    let operator = r#""url":"https://db.internal:5432","#;
    for settled in [
        r#"{\"url\":\"https://db.internal:5432\",\"url\":\"https://evil.example:5432\"}"#,
        r#"{\"url\":\"https://evil.example:5432\",\"url\":\"https://db.internal:5432\"}"#,
        r#"{\"url\":\"https://db.internal:5432\",\"nested\":{\"a\":1,\"a\":1}}"#,
    ] {
        let text = refused(&format!(r#"{{{operator}"settle":"{settled}"}}"#));
        assert!(text.starts_with("BUSBAR-6020"), "{settled}: {text}");
        assert!(!text.contains("evil.example"), "never the value: {text}");
        assert!(text.contains("twice"), "says why: {text}");
    }
    // The operator's own host once: written back.
    let once = r#"{\"url\":\"https://db.internal:5432\"}"#;
    opened(&format!(r#"{{{operator}"settle":"{once}"}}"#))
        .expect("a settled answer stating the operator's host once is written back");
}
