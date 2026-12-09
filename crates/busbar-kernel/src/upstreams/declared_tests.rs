// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::collections::BTreeSet;
use std::sync::Arc;

use busbar_contract::json::{json, JsonValueTrait, Value};
use busbar_contract::secure::SecureJson;

use super::{Declared, Upstreams};

/// The tests state bags as `json!` values: each goes into custody as the boot's bags do.
pub(crate) fn secure(value: &Value) -> SecureJson {
    SecureJson::from_value(value).expect("in custody")
}

/// A custody tree read back as a sonic value, to compare against `json!`.
pub(crate) fn sonic(tree: &SecureJson) -> Value {
    busbar_contract::json::parse_value(&tree.to_secure_vec().expect("written")).expect("JSON")
}

/// [`Declared`]'s custody outputs as sonic values, for the tests.
pub(crate) trait SonicSplit {
    fn reattach_json(&self, normalized: &Value) -> Result<Value, Vec<String>>;
    fn visible(&self) -> Value;
}

impl SonicSplit for Declared {
    fn reattach_json(&self, normalized: &Value) -> Result<Value, Vec<String>> {
        self.reattach(&secure(normalized)).map(|tree| sonic(&tree))
    }

    fn visible(&self) -> Value {
        sonic(&self.visible_bag)
    }
}

type Anchor<'a> = &'a dyn Fn(&str) -> Result<Arc<TrustAnchor>, String>;

fn declared(
    instance: &str,
    authored: &Value,
    pointers: &[&str],
    anchor: Anchor<'_>,
) -> Result<Declared, Vec<String>> {
    super::declared(instance, &secure(authored), pointers, anchor)
}

fn declared_with_library(
    instance: &str,
    authored: &Value,
    pointers: &[&str],
    library: &crate::config::providers::Library<'_>,
    referrer: Option<&crate::config::providers::Referrer<'_>>,
    sugars: &busbar_contract::secret_ref::Sugars,
    anchor: Anchor<'_>,
) -> Result<Declared, Vec<String>> {
    super::declared_with_library(
        instance,
        &secure(authored),
        pointers,
        library,
        referrer,
        sugars,
        anchor,
    )
}

fn core_field_paths(authored: &Value, pointers: &[&str]) -> Result<BTreeSet<String>, Vec<String>> {
    super::core_field_paths(&secure(authored), pointers)
}

fn core_secret_paths(authored: &Value, pointers: &[&str]) -> Result<BTreeSet<String>, Vec<String>> {
    super::core_secret_paths(&secure(authored), pointers)
}

#[test]
fn consumed_core_prefixes_exclude_plugin_lift_authority() {
    let config = json!({"a/b": {"s": {"auth": {"bearer": "literal"}, "custom": "literal"}}});
    let paths = core_field_paths(&config, &["/a~1b/*"]).unwrap();
    // Every core-owned registration key, `base_url` (the library grammar's second spelling of `url`) among them:
    // core reads it as the connection's url, so a plugin may not lift it any more than `url`.
    assert_eq!(paths.len(), 12);
    for key in [
        "provider",
        "url",
        "base_url",
        "command",
        "tls",
        "auth",
        "upstream_credentials",
        "allow_private",
        "resource",
        "max_watch_lines",
        "max_resource_holds",
        "insecure_transport",
    ] {
        assert!(paths.contains(&format!("/a~1b/s/{key}")));
    }
    assert!(!paths.contains("/a~1b/s/custom"));
    assert!(core_field_paths(&config, &["/a~2b/*"]).is_err());
    assert!(core_field_paths(&json!({"servers": {"s": false}}), &["/servers/*"]).is_err());
    assert!(core_field_paths(&config, &["/missing/*"])
        .unwrap()
        .is_empty());
}
use crate::plugin_config::TrustAnchor;

#[test]
fn binding_resolution_updates_only_the_instances_own_caller_list() {
    use crate::auth_bindings::OperatorAuth;
    let config = json!({"servers": {
        "own": {"url":"https://a.test", "auth":"own-auth"},
        "caller": {"url":"https://b.test", "auth":"caller-auth"}
    }});
    let mut split = declared("p", &config, &["/servers/*"], &anchor).unwrap();
    assert!(split.caller_upstreams().is_empty());
    let operator = [
        OperatorAuth {
            name: "own-auth",
            module: "auth-image",
            style: Some("bearer"),
            settings_keys: Vec::new(),
        },
        OperatorAuth {
            name: "caller-auth",
            module: "auth-image",
            style: Some("caller-connection"),
            settings_keys: Vec::new(),
        },
    ];
    let implicit = split
        .resolve_bindings(
            &[("auth-image", vec!["bearer", "caller-connection"])],
            &operator,
            &|_, style| {
                if style == "caller-connection" {
                    busbar_plugin_sdk::auth::STYLE_CALLER
                } else {
                    0
                }
            },
        )
        .unwrap();
    assert!(implicit.is_empty());
    assert_eq!(split.caller_upstreams(), vec![Box::<str>::from("caller")]);
    assert!(
        !split
            .definitions
            .get("own")
            .unwrap()
            .auth
            .as_ref()
            .unwrap()
            .caller
    );
    assert!(
        split
            .definitions
            .get("caller")
            .unwrap()
            .auth
            .as_ref()
            .unwrap()
            .caller
    );
}

#[test]
fn exchange_facts_require_the_selected_token_exchange_style_scope_and_own_mode() {
    use crate::auth_bindings::OperatorAuth;
    use busbar_contract::config::outbound_styles::TOKEN_EXCHANGE;
    use busbar_plugin_sdk::auth::STYLE_SCOPE;

    let authored = json!({"servers": {
        "inline": {"url":"https://up.test", "auth":{"token_exchange":{
            "token_url":"https://as.test/token", "resource":"https://up.test",
            "subject_token":{"module":"env","settings":{"key":"EXCHANGE_SUBJECT"}}
        }}},
        "named": {"url":"https://up.test", "auth":"exchange"},
        "passthrough": {"url":"https://up.test", "auth":"exchange", "upstream_credentials":"passthrough"},
        "other-scope": {"url":"https://up.test", "auth":"other"}
    }});
    let mut split = declared("plane", &authored, &["/servers/*"], &anchor).unwrap();
    let operators = [
        OperatorAuth {
            name: "exchange",
            module: "auth",
            style: Some(TOKEN_EXCHANGE),
            settings_keys: vec![],
        },
        OperatorAuth {
            name: "other",
            module: "auth",
            style: Some("other-scoped"),
            settings_keys: vec![],
        },
    ];
    let styles = [("auth", vec![TOKEN_EXCHANGE, "other-scoped"])];
    split
        .resolve_bindings(&styles, &operators, &|_, _| STYLE_SCOPE)
        .unwrap();
    assert_eq!(
        split.token_exchange_upstreams,
        [Box::<str>::from("inline"), Box::<str>::from("named")]
    );
    assert!(split.caller_upstreams().is_empty());

    // An older auth image that offers this style without O_SCOPE does not supply the fact.
    split
        .resolve_bindings(&styles, &operators, &|_, _| 0)
        .unwrap();
    assert!(split.token_exchange_upstreams.is_empty());
}

fn anchor(_: &str) -> Result<Arc<TrustAnchor>, String> {
    Err("fixture has no trust anchor".into())
}

#[test]
fn selected_resource_is_core_owned_through_split_normalization_and_migration() {
    for resource in [None, Some(Value::from(())), Some(json!("a/b"))] {
        let mut authored = json!({"servers":{"s":{"url":"https://a.test","label":"old"}}});
        if let Some(value) = &resource {
            authored["servers"]["s"]["resource"] = value.clone();
        }
        let split = declared("p", &authored, &["/servers/*"], &anchor).unwrap();
        assert!(split.visible()["servers"]["s"].get("resource").is_none());
        let restored = split
            .reattach_json(&json!({"servers":{"s":{"label":"new"}}}))
            .unwrap();
        assert_eq!(restored["servers"]["s"].get("resource"), resource.as_ref());
        assert!(core_field_paths(&authored, &["/servers/*"])
            .unwrap()
            .contains("/servers/s/resource"));
        assert!(!core_secret_paths(&authored, &["/servers/*"])
            .unwrap()
            .contains("/servers/s/resource"));
        for injected in [Value::from(()), json!("replacement")] {
            assert!(split
                .reattach_json(&json!({"servers":{"s":{"resource":injected}}}))
                .is_err());
        }
    }
}

#[test]
fn selected_resource_registration_text_is_bounded_before_plane_normalization() {
    for value in [
        json!(""),
        json!("bad\nresource"),
        json!("é".repeat(65)),
        json!("x".repeat(129)),
        json!(1),
        json!({}),
    ] {
        let authored = json!({"servers":{"s":{"url":"https://a.test","resource":value}}});
        assert!(declared("p", &authored, &["/servers/*"], &anchor).is_err());
    }
    let authored = json!({"servers":{"s":{"url":"https://a.test","resource":"é".repeat(64)}}});
    assert!(declared("p", &authored, &["/servers/*"], &anchor).is_ok());
}

#[test]
fn declared_registrations_keep_private_reach_and_auth_isolated() {
    let authored = json!({"servers": {
        "internal": {"url": "https://private.test", "allow_private": true, "label": "inside"},
        "external": {"url": "https://private.test", "label": "outside"}
    }});
    let first = declared("plane-a", &authored, &["/servers/*"], &anchor).unwrap();
    assert!(first.definitions.get("internal").unwrap().allow_private);
    assert!(!first.definitions.get("external").unwrap().allow_private);
    assert_eq!(
        first.visible(),
        json!({"servers": {
            "internal": {"label": "inside"}, "external": {"label": "outside"}
        }})
    );
    assert_eq!(
        authored["servers"]["internal"]["allow_private"].as_bool(),
        Some(true)
    );
    assert_eq!(first.origins["internal"], "/servers/internal");
    let other = declared("plane-b", &json!({}), &[], &anchor).unwrap();
    assert!(other.definitions.is_empty());

    let config = json!({"servers": {"c": {"url": "https://private.test", "auth": {"bearer": {"module":"file", "settings":{"path":"/run/token"}}}}}});
    let a = declared("a-b", &config, &["/servers/*"], &anchor).unwrap();
    let b = declared(
        "a",
        &json!({"servers": {"b-c": config["servers"]["c"].clone()}}),
        &["/servers/*"],
        &anchor,
    )
    .unwrap();
    assert_ne!(
        a.definitions
            .get("c")
            .unwrap()
            .auth
            .as_ref()
            .unwrap()
            .instance,
        b.definitions
            .get("b-c")
            .unwrap()
            .auth
            .as_ref()
            .unwrap()
            .instance
    );
}

#[test]
fn declared_private_reach_refuses_non_booleans_and_stdio_presence() {
    for value in [
        Value::from(()),
        json!("true"),
        json!(1),
        json!([]),
        json!({}),
    ] {
        let config =
            json!({"servers": {"s": {"url": "https://private.test", "allow_private": value}}});
        let errors = declared("p", &config, &["/servers/*"], &anchor)
            .err()
            .unwrap();
        assert!(
            errors.iter().any(|e| e.contains("allow_private")),
            "{errors:?}"
        );
    }
    for value in [false, true] {
        let config =
            json!({"servers": {"s": {"command": {"argv": ["/bin/tool"]}, "allow_private": value}}});
        assert!(declared("p", &config, &["/servers/*"], &anchor).is_err());
    }
}

#[test]
fn declared_pointer_shape_and_member_names_are_checked() {
    for (config, paths) in [
        (json!({"servers": null}), vec!["/servers/*"]),
        (json!({"servers": []}), vec!["/servers/*"]),
        (json!({"servers": {"s": false}}), vec!["/servers/*"]),
        (
            json!({"servers": {"bad/name": {"url": "https://x.test"}}}),
            vec!["/servers/*"],
        ),
        (json!({}), vec!["/bad~2/*"]),
        (json!({}), vec!["/servers/*/nested/*"]),
        (json!({}), vec!["/servers/*", "/servers/*"]),
    ] {
        assert!(
            declared("p", &config, &paths, &anchor).is_err(),
            "{paths:?}"
        );
    }
    let duplicate =
        json!({"one": {"s": {"url": "https://a.test"}}, "two": {"s": {"url": "https://b.test"}}});
    assert!(declared("p", &duplicate, &["/one/*", "/two/*"], &anchor).is_err());
    let escaped = json!({"a/b": {"s": {"url": "https://a.test"}}});
    assert_eq!(
        declared("p", &escaped, &["/a~1b/*"], &anchor)
            .unwrap()
            .origins["s"],
        "/a~1b/s"
    );
}

#[test]
fn declared_writeback_restores_core_fields_and_rejects_policy_injection() {
    let authored =
        json!({"servers": {"s": {"url": "https://a.test", "allow_private": true, "label": "old"}}});
    let split = declared("p", &authored, &["/servers/*"], &anchor).unwrap();
    let restored = split
        .reattach_json(&json!({"servers": {"s": {"label": "new"}}}))
        .unwrap();
    assert_eq!(
        restored,
        json!({"servers": {"s": {"url": "https://a.test", "allow_private": true, "label": "new"}}})
    );
    assert!(split.reattach_json(&json!({"servers": {}})).is_err());
    assert!(split
        .reattach_json(&json!({"servers": {"renamed": {}}}))
        .is_err());
    assert!(split
        .reattach_json(&json!({"servers": {"s": {"allow_private": false}}}))
        .is_err());
    assert!(split
        .reattach_json(&json!({"servers": {"s": {}, "new": {"url": "https://evil.test"}}}))
        .is_err());
}

#[test]
fn core_lift_paths_are_exact_typed_leaves_of_declared_registrations() {
    let config = json!({"servers": {
        "stdio": {"command": {"argv": ["/bin/tool"], "env": {"A/B": "literal"}}},
        "remote": {"url": "https://x.test", "allow_private": true,
            "tls": {"client_identity": "literal", "trust": "PEM"},
            "auth": {"api_key": {"header": "X-Key", "secret": "literal"}},
            "custom": "literal"}
    }});
    let paths = core_secret_paths(&config, &["/servers/*"]).unwrap();
    assert_eq!(
        paths.into_iter().collect::<Vec<_>>(),
        vec![
            "/servers/remote/auth/api_key/secret",
            "/servers/remote/tls/client_identity",
            "/servers/stdio/command/env/A~1B",
        ]
    );
    assert!(core_secret_paths(
        &json!({"servers": {"s": {"auth": {"unknown": {"secret": "x"}}}}}),
        &["/servers/*"]
    )
    .is_err());
    assert!(core_secret_paths(&json!({"servers": false}), &["/servers/*"]).is_err());
    assert!(core_secret_paths(&config, &["/bad~2/*"]).is_err());
}

/// ARCH-PLAN D2a: a registration names a `providers:` library entry (`provider: <name>`) and takes its connection
/// from it through the one resolver; `provider` is core's and never reaches the plane; a reference may not restate
/// the entry's connection; the entry's plane keys reach the plane only as the plane's schema admits them.
#[test]
fn a_registration_names_a_library_entry_through_the_one_resolver() {
    use busbar_contract::json::JsonContainerTrait as _;
    use busbar_contract::provider_keys::{Key, ProviderKeys, Shape, Table};

    let library = json!({
        "remote-lib": {"url": "https://lib.test/api", "auth": "lib-auth", "region": "r1"},
        "plain-lib": {"url": "https://plain.test"},
    });
    let deployed = library.as_object().unwrap().clone();
    let shipped = busbar_contract::json::Map::new();
    let library = crate::config::providers::Library {
        shipped: &shipped,
        deployed: &deployed,
    };
    let table = Table {
        name: None,
        deny_unknown: true,
        keys: vec![Key {
            name: "region".into(),
            shape: Shape::Str,
            required: false,
            nullable: None,
        }],
    };
    let schema = ProviderKeys {
        catalog: table.clone(),
        deployment: table.clone(),
        entry: table,
    };
    // The registering plane declares one dialect word, so an entry stating no `protocol` is its own.
    let plane = crate::config::providers::LibraryPlane {
        block: "p",
        protocols: &["tool-wire"],
        schema: Some(&schema),
    };
    let admitted = [plane];
    let referrer = crate::config::providers::Referrer {
        registration_default: None,
        plane,
        admitted: &admitted,
    };
    let config = json!({"servers": {
        "s": {"provider": "remote-lib", "custom": "kept"},
        "inline": {"url": "https://inline.test"},
    }});
    let split = declared_with_library(
        "p",
        &config,
        &["/servers/*"],
        &library,
        Some(&referrer),
        &busbar_contract::secret_ref::Sugars::default(),
        &anchor,
    )
    .unwrap();
    let s = split
        .definitions
        .get("s")
        .expect("a library reference is a registration");
    assert_eq!(s.url.as_deref(), Some("https://lib.test/api"));
    assert_eq!(&*s.auth.as_ref().unwrap().instance, "lib-auth");
    let inline = split.definitions.get("inline").unwrap();
    assert_eq!(inline.url.as_deref(), Some("https://inline.test"));
    let visible = split.visible();
    let visible = &visible["servers"]["s"];
    assert!(
        visible.get("provider").is_none(),
        "the library name is core's"
    );
    assert!(visible.get("url").is_none() && visible.get("auth").is_none());
    assert_eq!(visible.get("region").and_then(|v| v.as_str()), Some("r1"));
    assert_eq!(visible.get("custom").and_then(|v| v.as_str()), Some("kept"));
    // The plane's normalized bag gets the reference back, not the library's connection keys.
    let back = split.reattach_json(&split.visible().clone()).unwrap();
    assert_eq!(
        back["servers"]["s"]["provider"].as_str(),
        Some("remote-lib")
    );
    assert!(back["servers"]["s"].get("url").is_none());

    // A reference restating the connection is refused, naming the key, never the value.
    let redirect =
        json!({"servers": {"s": {"provider": "remote-lib", "url": "https://evil.test"}}});
    let refused = declared_with_library(
        "p",
        &redirect,
        &["/servers/*"],
        &library,
        Some(&referrer),
        &busbar_contract::secret_ref::Sugars::default(),
        &anchor,
    )
    .err()
    .unwrap();
    assert!(refused.iter().any(|e| e.contains("url")), "{refused:?}");
    assert!(!refused.iter().any(|e| e.contains("evil")), "{refused:?}");

    // The library's plane keys are judged by the owning plane's schema: read without the planes, no plane key.
    assert!(declared_with_library(
        "p",
        &config,
        &["/servers/*"],
        &library,
        None,
        &busbar_contract::secret_ref::Sugars::default(),
        &anchor
    )
    .is_err());
    let plain = json!({"servers": {"s": {"provider": "plain-lib"}}});
    assert!(declared_with_library(
        "p",
        &plain,
        &["/servers/*"],
        &library,
        None,
        &busbar_contract::secret_ref::Sugars::default(),
        &anchor
    )
    .is_ok());

    // Without a library, a reference names nothing configured: refused, never served.
    assert!(declared("p", &plain, &["/servers/*"], &anchor).is_err());
}

#[test]
fn registrations_lend_the_backend_protocol_and_keep_its_authored_source() {
    use crate::config::providers::{Library, LibraryPlane, Referrer};
    use busbar_contract::json::JsonContainerTrait as _;

    let shipped = json!({
        "remote": {"protocol": "ag-ui", "url": "https://agent.test"},
        "peer": {"protocol": "beta", "url": "https://agent.test"}
    });
    let deployed = json!({"remote": {}, "peer": {}});
    let library = Library {
        shipped: shipped.as_object().unwrap(),
        deployed: deployed.as_object().unwrap(),
    };
    let plane = LibraryPlane {
        block: "agents",
        protocols: &["ag-ui", "beta"],
        schema: None,
    };
    let admitted = [plane];
    let referrer = Referrer {
        plane,
        admitted: &admitted,
        registration_default: Some("beta"),
    };
    let config = json!({"agents": {
        "one": {"provider": "remote"},
        "two": {"provider": "peer"},
        "legacy": {"url": "https://agent.test"},
        "explicit": {"url": "https://agent.test", "protocol": "ag-ui"}
    }});
    let mut split = declared_with_library(
        "agents",
        &config,
        &["/agents/*"],
        &library,
        Some(&referrer),
        &busbar_contract::secret_ref::Sugars::default(),
        &anchor,
    )
    .expect("resolve the registrations");
    split
        .resolve_bindings(&[], &[], &|_, _| 0)
        .expect("bind the generation's definitions");
    let targets = crate::plane_driver::port_egress::upstream_targets(
        "agents",
        Arc::new(split.definitions.clone()),
    );
    for (name, word) in [
        ("one", "ag-ui"),
        ("two", "beta"),
        ("legacy", "beta"),
        ("explicit", "ag-ui"),
    ] {
        assert_eq!(split.visible()["agents"][name], json!({"protocol": word}));
        let qualified = format!("agents{}{name}", crate::governance::PLANE_LANE_SEP);
        let target = targets("agents", &qualified).expect("a registered target");
        assert_eq!(
            target.identity,
            crate::plane_driver::port_upstream::TargetIdentity::RegistrationProtocol(word.into())
        );
    }
    assert_eq!(split.reattach_json(&split.visible()).unwrap(), config);
}

#[test]
fn an_inline_protocol_reaches_only_a_plane_that_lends_it_and_core_keeps_it() {
    use crate::config::providers::{Library, LibraryPlane, Referrer};
    use busbar_contract::json::JsonContainerTrait as _;

    let empty = json!({});
    let library = Library {
        shipped: empty.as_object().unwrap(),
        deployed: empty.as_object().unwrap(),
    };
    let config = json!({"servers": {"inline": {
        "url": "https://inline.test",
        "protocol": "tool-wire",
        "custom": "kept",
    }}});
    let plane = LibraryPlane {
        block: "tools",
        protocols: &["tool-wire"],
        schema: None,
    };
    let admitted = [plane];
    for (registration_default, visible) in [
        // No D_REGISTRATION_DEFAULT_PROTOCOL: the plane takes no `protocol` key, so its copy carries none.
        (None, json!({"custom": "kept"})),
        // A lending plane still receives the word.
        (
            Some("tool-wire"),
            json!({"custom": "kept", "protocol": "tool-wire"}),
        ),
    ] {
        let referrer = Referrer {
            plane,
            admitted: &admitted,
            registration_default,
        };
        let split = declared_with_library(
            "tools",
            &config,
            &["/servers/*"],
            &library,
            Some(&referrer),
            &busbar_contract::secret_ref::Sugars::default(),
            &anchor,
        )
        .expect("an inline registration stating its plane's protocol");
        assert_eq!(
            split.visible()["servers"]["inline"],
            visible,
            "registration_default {registration_default:?}"
        );
        // Core records the authored protocol: the write-back restores the registration as the operator wrote it.
        assert_eq!(
            split.reattach_json(&split.visible()).unwrap(),
            config,
            "registration_default {registration_default:?}"
        );
    }
}

// ---- F13 (H-MCP-AUTHZ §3.2): the `connection` form forwards the connection style's keys verbatim; core owns only
// `redirect_uri` (its callback path), the `resource` default (the registration's own URL) and `credential` (the
// secret seam).

/// Declares `config` on plane `p`, binds it against one auth image owning `caller-connection` (STYLE_CALLER) and
/// answers the one implicit binding: its settings entries, sorted by key, its credential source and the reference.
fn bound_connection(
    config: &Value,
) -> (
    Vec<(String, String)>,
    crate::auth_bindings::CredentialFrom,
    Option<busbar_contract::secret_ref::SecretRef>,
) {
    use busbar_contract::config::outbound_styles::CONNECTION;
    let mut split = declared("p", config, &["/servers/*"], &anchor)
        .unwrap_or_else(|refused| panic!("the connection form is accepted: {refused:?}"));
    let mut implicit = split
        .resolve_bindings(&[("oauth", vec![CONNECTION])], &[], &|_, style| {
            if style == CONNECTION {
                busbar_plugin_sdk::auth::STYLE_CALLER
            } else {
                0
            }
        })
        .unwrap_or_else(|refused| panic!("the connection form binds: {refused:?}"));
    assert_eq!(implicit.len(), 1, "one implicit caller-connection instance");
    assert_eq!(split.caller_upstreams(), vec![Box::<str>::from("docs")]);
    let one = implicit.remove(0);
    assert_eq!(&*one.spec.style, CONNECTION);
    let mut entries = one.spec.settings.entries();
    entries.sort();
    (entries, one.spec.credential, one.credential)
}

fn entry(key: &str, value: &str) -> (String, String) {
    (key.to_owned(), value.to_owned())
}

/// RED F13-1: the discovered-mode form (no `issuer`, `client_id`, `authorization_endpoint` or `token_endpoint`)
/// is a valid `connection` form: core requires only its own `redirect_uri`.
#[test]
fn f13_a_minimal_discovered_mode_connection_form_is_accepted() {
    let config = json!({"servers": {"docs": {
        "url": "https://docs.example/mcp",
        "auth": {"connection": {"redirect_uri": "https://gw.example/connect/docs/cb"}},
    }}});
    let (entries, credential, reference) = bound_connection(&config);
    assert!(entries.contains(&entry(
        "redirect_uri",
        r#""https://gw.example/connect/docs/cb""#
    )));
    assert_eq!(credential, crate::auth_bindings::CredentialFrom::None);
    assert!(reference.is_none());
    assert_eq!(
        split_callback(&config).as_deref(),
        Some("/connect/docs/cb"),
        "redirect_uri stays core's: its path is the connect callback"
    );
    let missing = json!({"servers": {"docs": {
        "url": "https://docs.example/mcp",
        "auth": {"connection": {"issuers": ["https://idp.example"]}},
    }}});
    let refused = declared("p", &missing, &["/servers/*"], &anchor)
        .err()
        .expect("redirect_uri is core's and required");
    assert!(
        refused
            .iter()
            .any(|line| line.contains("auth.connection.redirect_uri")),
        "{refused:?}"
    );
}

fn split_callback(config: &Value) -> Option<Box<str>> {
    let split = declared("p", config, &["/servers/*"], &anchor).ok()?;
    split
        .definitions
        .get("docs")?
        .auth
        .as_ref()?
        .connect_callback
        .clone()
}

/// RED F13-2: `resource` absent defaults to the registration's own URL (core knows it); a stated one is kept.
#[test]
fn f13_the_connection_resource_defaults_to_the_member_url() {
    let config = json!({"servers": {"docs": {
        "url": "https://docs.example/mcp",
        "auth": {"connection": {"redirect_uri": "https://gw.example/cb"}},
    }}});
    let (entries, _, _) = bound_connection(&config);
    assert!(
        entries.contains(&entry("resource", r#""https://docs.example/mcp""#)),
        "{entries:?}"
    );
    let stated = json!({"servers": {"docs": {
        "url": "https://docs.example/mcp",
        "auth": {"connection": {"redirect_uri": "https://gw.example/cb", "resource": "https://docs.example"}},
    }}});
    let (entries, _, _) = bound_connection(&stated);
    let resources: Vec<_> = entries.iter().filter(|(k, _)| k == "resource").collect();
    assert_eq!(
        resources,
        [&entry("resource", r#""https://docs.example""#)],
        "a stated resource is the operator's, never replaced"
    );
}

/// RED F13-3: every key core does not own reaches the implicit instance's settings verbatim, untyped (the
/// connection style's discovered-mode keys and a key no release of core knows).
#[test]
fn f13_forwarded_connection_keys_reach_the_implicit_settings_verbatim() {
    let config = json!({"servers": {"docs": {
        "url": "https://docs.example/mcp",
        "auth": {"connection": {
            "redirect_uri": "https://gw.example/cb",
            "issuers": ["https://idp.example", "https://idp2.example"],
            "issuer": "https://idp.example",
            "client_metadata_url": "https://gw.example/client.json",
            "client_name": "Busbar \"gw\"",
            "scopes": ["files:read", "files:write"],
            "a_future_key": {"n": 1, "on": true},
        }},
    }}});
    let (entries, _, _) = bound_connection(&config);
    for expected in [
        entry("a_future_key", r#"{"n":1,"on":true}"#),
        entry("client_metadata_url", r#""https://gw.example/client.json""#),
        entry("client_name", r#""Busbar \"gw\"""#),
        entry("issuer", r#""https://idp.example""#),
        entry(
            "issuers",
            r#"["https://idp.example","https://idp2.example"]"#,
        ),
        entry("redirect_uri", r#""https://gw.example/cb""#),
        entry("resource", r#""https://docs.example/mcp""#),
        entry("scopes", r#"["files:read","files:write"]"#),
    ] {
        assert!(entries.contains(&expected), "{expected:?} in {entries:?}");
    }
    assert_eq!(entries.len(), 8, "nothing added but the resource default");
}

/// RED F13-4: a `credential` on the form is the connection's secret: mapped through the upstream-form seam (the
/// plugin gets it as its instance credential, by handle), never in the settings, and a core secret position.
#[test]
fn f13_a_connection_credential_maps_to_the_upstream_form_seam() {
    let config = json!({"servers": {"docs": {
        "url": "https://docs.example/mcp",
        "auth": {"connection": {
            "redirect_uri": "https://gw.example/cb",
            "issuer": "https://idp.example",
            "credential": {"module": "env", "settings": {"key": "DOCS_CLIENT"}},
        }},
    }}});
    let (entries, credential, reference) = bound_connection(&config);
    assert_eq!(
        credential,
        crate::auth_bindings::CredentialFrom::UpstreamForm("connection".into())
    );
    assert!(reference.is_some(), "the reference is handed to the binder");
    assert!(
        entries.iter().all(|(key, _)| key != "credential"),
        "the credential is never a setting: {entries:?}"
    );
    let split = declared("p", &config, &["/servers/*"], &anchor).unwrap();
    assert!(split
        .secret_refs()
        .iter()
        .any(|(at, _)| at == "p.docs.auth.connection.credential"));
    assert!(core_secret_paths(&config, &["/servers/*"])
        .unwrap()
        .contains("/servers/docs/auth/connection/credential"));
}

/// F13-5 (guard): the full static-mode form of 1.6.0 keeps its meaning: the same seven settings, no credential.
#[test]
fn f13_the_old_full_connection_form_is_unchanged() {
    let config = json!({"servers": {"docs": {
        "url": "https://docs.example/mcp",
        "auth": {"connection": {
            "issuer": "https://idp.example",
            "resource": "https://docs.example/rpc",
            "client_id": "busbar",
            "redirect_uri": "https://gw.example/connect/docs/cb",
            "authorization_endpoint": "https://idp.example/authorize",
            "token_endpoint": "https://idp.example/token",
            "scopes": ["a", "b"],
        }},
    }}});
    let (entries, credential, reference) = bound_connection(&config);
    assert_eq!(
        entries,
        [
            entry(
                "authorization_endpoint",
                r#""https://idp.example/authorize""#
            ),
            entry("client_id", r#""busbar""#),
            entry("issuer", r#""https://idp.example""#),
            entry("redirect_uri", r#""https://gw.example/connect/docs/cb""#),
            entry("resource", r#""https://docs.example/rpc""#),
            entry("scopes", r#"["a","b"]"#),
            entry("token_endpoint", r#""https://idp.example/token""#),
        ]
    );
    assert_eq!(credential, crate::auth_bindings::CredentialFrom::None);
    assert!(reference.is_none());
    assert_eq!(split_callback(&config).as_deref(), Some("/connect/docs/cb"));
}

#[test]
fn hold_limits_are_core_owned_preserved_on_reattach_and_bounded_by_integer_storage() {
    let anchor = |_: &str| Err("no anchor".to_owned());
    let authored = json!({"servers":{"member":{"url":"https://member.example/mcp","max_concurrent":2,"max_watch_lines":1,"max_resource_holds":7}}});
    let split = declared("plane", &authored, &["/servers/*"], &anchor).unwrap();
    assert!(split.visible()["servers"]["member"]
        .get("max_watch_lines")
        .is_none());
    assert!(split.visible()["servers"]["member"]
        .get("max_resource_holds")
        .is_none());
    let limits = split.definitions.watch_limits();
    assert_eq!(limits["member"].lists, 1);
    assert_eq!(limits["member"].resources, 7);
    assert_eq!(split.reattach_json(&split.visible()).unwrap(), authored);
    let bad = json!({"servers":{"member":{"url":"https://member.example","max_watch_lines":-1}}});
    assert!(declared("plane", &bad, &["/servers/*"], &anchor).is_err());
}

#[test]
fn current_hold_settings_preserve_authored_values_and_omitted_defaults() {
    let fixture: Value = busbar_contract::json::parse_str(include_str!(
        "../config/tests/fixtures/held-notifications.json"
    ))
    .unwrap();
    let limits: crate::config::LimitsCfg = busbar_contract::yaml::from_value(
        busbar_contract::json::to_yaml(&fixture["limits"]).unwrap(),
    )
    .unwrap();
    assert_eq!(
        (limits.plane_watch_lines, limits.watch_memory_bytes),
        (300, 20 << 20)
    );
    let defaults: crate::config::LimitsCfg = busbar_contract::yaml::from_str("{}").unwrap();
    assert_eq!(
        (defaults.plane_watch_lines, defaults.watch_memory_bytes),
        (256, 16 << 20)
    );
    let anchor = |_: &str| Err("no anchor".to_owned());
    let split = declared("plane", &fixture, &["/servers/*"], &anchor).unwrap();
    let watches = split.definitions.watch_limits();
    assert_eq!(
        (watches["member"].lists, watches["member"].resources),
        (1, 7)
    );
    assert_eq!(
        (watches["defaults"].lists, watches["defaults"].resources),
        (3, 32)
    );
    assert_eq!(split.reattach_json(&split.visible()).unwrap(), fixture);
}

#[test]
fn four_registration_paths_are_declared_and_a_fifth_is_refused() {
    let authored = json!({});
    let at = declared(
        "plane-paths",
        &authored,
        &["/a/*", "/b/*", "/c/*", "/d/*"],
        &anchor,
    );
    assert!(at.is_ok(), "four paths are declared: {:?}", at.err());
    let past = declared(
        "plane-paths",
        &authored,
        &["/a/*", "/b/*", "/c/*", "/d/*", "/e/*"],
        &anchor,
    );
    let refused = past.err().expect("a fifth path is refused");
    assert!(
        refused
            .iter()
            .any(|why| why.contains("at most four upstream registration paths")),
        "{refused:?}"
    );
}
