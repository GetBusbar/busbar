// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_contract::config::UpstreamCreds;
use busbar_plugin_sdk::auth::{STYLE_CALLER, STYLE_SCOPE};

use super::*;
use crate::config::min3::{UpstreamAuthCfg, UpstreamAuthForm};

/// A plane's stated binding for `word` (D_PROTOCOL_AUTH): a header-carried key when `key_header` is set, else a
/// bearer, in the settings shape the bundled planes state.
fn header_row(word: &str, key_header: Option<&str>) -> ProtocolAuth {
    let (style, header) = match key_header {
        Some(h) => ("api-key", format!("\"header\":\"{h}\",")),
        None => ("bearer", String::new()),
    };
    ProtocolAuth {
        word: word.into(),
        style: style.into(),
        settings: Settings::Stated(
            format!(
                "{{{header}\"own\":{{}},\"passthrough\":{{}},\"families\":[],\"protocol\":\"{word}\"}}"
            )
            .into(),
        ),
    }
}

fn provider<'a>(name: &'a str, protocol: &'a str) -> ProviderView<'a> {
    ProviderView {
        name,
        protocol,
        base_url: None,
        auth: ProviderAuth::None,
        has_api_key: true,
        token_url: None,
        scope: None,
        subject: None,
    }
}

fn member<'a>(plane: &'a str, provider: &'a str) -> MemberView<'a> {
    MemberView {
        member: "m",
        plane,
        image: "models",
        provider,
        wire_format: None,
    }
}

fn rows() -> Vec<(&'static str, Vec<ProtocolAuth>)> {
    vec![(
        "models",
        vec![
            header_row("openai", None),
            header_row("anthropic", Some("x-api-key")),
        ],
    )]
}

fn styles() -> Vec<(&'static str, Vec<&'static str>)> {
    vec![
        ("hdr", vec!["bearer", "api-key"]),
        // auth-oauth declares `token-exchange` too (busbar_contract::config::outbound_styles::TOKEN_EXCHANGE);
        // 7247f5d1f1 binds an operator instance of it.
        ("oauth", vec!["caller-connection", "token-exchange"]),
    ]
}

fn plan<'a>(
    members: &'a [MemberView<'a>],
    providers: &'a [ProviderView<'a>],
    rows: &'a [(&'a str, Vec<ProtocolAuth>)],
    styles: &'a [(&'a str, Vec<&'a str>)],
    operator: &'a [OperatorAuth<'a>],
) -> ProviderPlan<'a> {
    ProviderPlan {
        members,
        providers,
        rows,
        styles,
        operator,
    }
}

/// Guards C-DIALECT-AUTH (b): two providers of two protocols open two implicit instances, one per
/// dialect, each with its own style (a model reaches a second protocol through a second `providers:` entry).
#[test]
fn two_providers_of_two_dialects_get_two_implicit_bindings() {
    let providers = [provider("p", "openai"), provider("q", "anthropic")];
    let members = [member("models1", "p"), member("models1", "q")];
    let (rows, styles) = (rows(), styles());
    let got = bind_providers(&plan(&members, &providers, &rows, &styles, &[])).unwrap();
    let mut names: Vec<_> = got.implicit.iter().map(|i| (&*i.name, &*i.style)).collect();
    names.sort();
    assert_eq!(
        names,
        [
            ("p-openai-outbound", "bearer"),
            ("q-anthropic-outbound", "api-key")
        ]
    );
}

/// Guards dedup by value (C-DIALECT-AUTH (i)): two plane instances of one image share one instance.
#[test]
fn two_planes_with_equal_rows_share_one_implicit_binding() {
    let providers = [provider("p", "openai")];
    let members = [member("models1", "p"), member("models2", "p")];
    let (rows, styles) = (rows(), styles());
    let got = bind_providers(&plan(&members, &providers, &rows, &styles, &[])).unwrap();
    assert_eq!(got.implicit.len(), 1);
    assert_eq!(&*got.implicit[0].name, "p-openai-outbound");
    assert_eq!(got.by_attempt.len(), 2);
}

/// Guards the `<p>-<d>-<v>-outbound` naming when planes of different images give one (p, d) two bindings.
#[test]
fn differing_rows_for_one_provider_dialect_name_by_the_first_plane() {
    let providers = [provider("p", "openai")];
    let a = member("models1", "p");
    let b = MemberView {
        image: "stream",
        plane: "st1",
        ..member("models1", "p")
    };
    let mut rows = rows();
    rows.push(("stream", vec![header_row("openai", Some("x-goog-api-key"))]));
    let styles = styles();
    let members = [a, b];
    let got = bind_providers(&plan(&members, &providers, &rows, &styles, &[])).unwrap();
    let mut names: Vec<_> = got.implicit.iter().map(|i| i.name.to_string()).collect();
    names.sort();
    assert_eq!(
        names,
        ["p-openai-models1-outbound", "p-openai-st1-outbound"]
    );
}

/// Guards the no-row refusal text.
#[test]
fn no_row_for_a_keyed_provider_refuses_with_todays_text() {
    let providers = [provider("p", "cohere")];
    let members = [member("models1", "p")];
    let (rows, styles) = (rows(), styles());
    let err = bind_providers(&plan(&members, &providers, &rows, &styles, &[]))
        .err()
        .unwrap();
    assert_eq!(
        err,
        ["member 'm': provider 'p' states no `auth:` and its plane states no outbound binding for the protocol 'cohere'"]
    );
}

/// Guards the squat refusal: an operator instance under an implicit name.
#[test]
fn an_operator_instance_under_an_implicit_name_refuses() {
    let providers = [provider("p", "openai")];
    let members = [member("models1", "p")];
    let (rows, styles) = (rows(), styles());
    let op = [OperatorAuth {
        name: "p-openai-outbound",
        module: "hdr",
        style: Some("bearer"),
        settings_keys: Vec::new(),
    }];
    let err = bind_providers(&plan(&members, &providers, &rows, &styles, &op))
        .err()
        .unwrap();
    assert_eq!(
        err,
        ["`auth.p-openai-outbound` is the name core gives an implicit outbound binding; name it in `providers.p.auth`"]
    );
}

/// Guards the explicit-binding fill: an operator binding of the row's style gets core's absent keys.
#[test]
fn an_explicit_binding_of_the_rows_style_gets_the_absent_core_keys() {
    let mut p = provider("p", "openai");
    p.auth = ProviderAuth::Instance("mine");
    let providers = [p];
    let members = [member("models1", "p")];
    let (rows, styles) = (rows(), styles());
    let op = [OperatorAuth {
        name: "mine",
        module: "hdr",
        style: Some("bearer"),
        settings_keys: vec!["own"],
    }];
    let got = bind_providers(&plan(&members, &providers, &rows, &styles, &op)).unwrap();
    let keys: Vec<_> = got.fills["mine"].iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, ["passthrough", "families", "protocol"]);
}

/// Guards the operator style check: a style its module does not declare refuses.
#[test]
fn an_operator_style_its_module_does_not_declare_refuses() {
    let op = [OperatorAuth {
        name: "mine",
        module: "hdr",
        style: Some("sigv4"),
        settings_keys: Vec::new(),
    }];
    let (rows, styles) = (rows(), styles());
    let err = bind_providers(&plan(&[], &[], &rows, &styles, &op))
        .err()
        .unwrap();
    assert_eq!(
        err,
        ["`auth.mine`: its module declares no outbound style `sigv4`"]
    );
}

fn connection_form() -> UpstreamAuthCfg {
    UpstreamAuthCfg {
        form: UpstreamAuthForm::Connection {
            redirect_uri: "https://gw.example.com/connect/cb?x=1".into(),
            credential: None,
            settings: busbar_contract::config::outbound_styles::Settings::Stated(
                r#"{"issuer":"https://idp","resource":"https://api.example.com","client_id":"c","redirect_uri":"https://gw.example.com/connect/cb?x=1","authorization_endpoint":"https://idp/a","token_endpoint":"https://idp/t"}"#
                    .into(),
            ),
        },
        cache_max_s: Some(300),
        implicit: Default::default(),
    }
}

fn flags(module: &str, style: &str) -> u64 {
    match (module, style) {
        ("oauth", "caller-connection") => STYLE_CALLER,
        ("oauth", "token-exchange") => STYLE_SCOPE,
        _ => 0,
    }
}

/// Guards C-UPSTREAM-AUTH's derivation: a `connection` form is caller-mode, opens `upstream-<n>-outbound` and
/// carries the callback path of its `redirect_uri`.
#[test]
fn a_connection_form_binds_caller_mode_with_its_callback_path() {
    let cfg = connection_form();
    let views = [UpstreamView {
        name: "gh",
        auth: Some(&cfg),
        upstream_credentials: None,
        stdio: false,
        url: None,
    }];
    let got = bind_upstreams(&views, &styles(), &[], &flags).unwrap();
    let auth = got[0].auth.clone().unwrap();
    assert_eq!(&*auth.instance, "upstream-gh-outbound");
    assert!(auth.caller && !auth.scoped && !auth.per_request);
    assert_eq!(auth.cache_max_s, Some(300));
    assert_eq!(auth.connect_callback.as_deref(), Some("/connect/cb"));
    assert_eq!(&*got[0].implicit.as_ref().unwrap().module, "oauth");
}

/// Guards the stdio refusal and the squat refusal for upstream forms.
#[test]
fn a_form_on_stdio_and_an_operator_squat_refuse() {
    let cfg = connection_form();
    let stdio = [UpstreamView {
        name: "s",
        auth: Some(&cfg),
        upstream_credentials: None,
        stdio: true,
        url: None,
    }];
    assert_eq!(
        bind_upstreams(&stdio, &styles(), &[], &flags)
            .err()
            .unwrap(),
        ["`upstreams.s.auth` has no carrier on `transport: stdio`"]
    );
    let squat = [OperatorAuth {
        name: "upstream-s-outbound",
        module: "oauth",
        style: None,
        settings_keys: Vec::new(),
    }];
    let http = [UpstreamView {
        stdio: false,
        ..stdio.into_iter().next().unwrap()
    }];
    assert_eq!(
        bind_upstreams(&http, &styles(), &squat, &flags).err().unwrap(),
        ["`auth.upstream-s-outbound` is the name core gives an implicit outbound binding; name it in `upstreams.s.auth`"]
    );
}

/// Guards the operator form: it names a configured instance whose style flags decide the mode.
#[test]
fn the_operator_form_reads_its_instances_style_flags() {
    let cfg = UpstreamAuthCfg {
        form: UpstreamAuthForm::Instance("x".into()),
        cache_max_s: None,
        implicit: Default::default(),
    };
    let view = [UpstreamView {
        name: "u",
        auth: Some(&cfg),
        upstream_credentials: None,
        stdio: false,
        url: None,
    }];
    let op = [OperatorAuth {
        name: "x",
        module: "oauth",
        style: Some("caller-connection"),
        settings_keys: Vec::new(),
    }];
    let got = bind_upstreams(&view, &styles(), &op, &flags).unwrap();
    assert!(got[0].implicit.is_none());
    assert!(got[0].auth.as_ref().unwrap().caller);
    assert!(bind_upstreams(&view, &styles(), &[], &flags).is_err());
}

/// Guards the three `upstream_credentials` refusals (IF §12.18 round 22) and the agreeing cases.
#[test]
fn upstream_credentials_must_agree_with_the_binding() {
    use UpstreamCreds::{Connection, Own, Passthrough};
    let ok = check_upstream_credentials;
    assert!(ok("u", Some(Connection), None, false)
        .unwrap_err()
        .contains("is `connection`, but its `auth` presents its own credential"));
    assert!(ok("u", Some(Connection), Some(false), true).is_err());
    assert!(ok("u", Some(Own), Some(true), true)
        .unwrap_err()
        .contains("is a per-caller connection"));
    assert!(ok("u", Some(Passthrough), Some(false), true).is_err());
    assert_eq!(ok("u", Some(Passthrough), Some(false), false), Ok(()));
    assert_eq!(ok("u", Some(Connection), Some(true), true), Ok(()));
    assert_eq!(ok("u", None, Some(true), true), Ok(()));
    assert_eq!(ok("u", Some(Own), None, false), Ok(()));
}

#[test]
fn scoped_upstream_bindings_use_collision_free_reserved_identity() {
    let cfg = connection_form();
    let resolve = |instance: &str, name: &str| {
        bind_upstreams_for(
            instance,
            &[UpstreamView {
                name,
                auth: Some(&cfg),
                upstream_credentials: Some(UpstreamCreds::Connection),
                stdio: false,
                url: None,
            }],
            &styles(),
            &[],
            &flags,
        )
        .unwrap()
    };
    let left = resolve("a-b", "c");
    let right = resolve("a", "b-c");
    let left = left[0].auth.as_ref().unwrap();
    let right = right[0].auth.as_ref().unwrap();
    assert_ne!(left.instance, right.instance);
    assert_eq!(&*left.instance, "\0upstream:3:a-b1:c");
    assert_eq!(&*right.instance, "\0upstream:1:a3:b-c");
    assert!(left.caller && right.caller);
    assert_eq!(left.connect_callback.as_deref(), Some("/connect/cb"));
}

#[test]
fn scoped_bindings_preserve_explicit_own_bindings_and_do_not_reserve_legacy_names() {
    let form = connection_form();
    let explicit = UpstreamAuthCfg {
        form: UpstreamAuthForm::Instance("upstream-c-outbound".into()),
        cache_max_s: Some(17),
        implicit: Default::default(),
    };
    let op = [OperatorAuth {
        name: "upstream-c-outbound",
        module: "oauth",
        style: Some("token-exchange"),
        settings_keys: Vec::new(),
    }];
    let views = [
        UpstreamView {
            name: "c",
            auth: Some(&form),
            upstream_credentials: Some(UpstreamCreds::Connection),
            stdio: false,
            url: None,
        },
        UpstreamView {
            name: "explicit",
            auth: Some(&explicit),
            upstream_credentials: Some(UpstreamCreds::Own),
            stdio: false,
            url: None,
        },
    ];
    let mask = |module: &str, style: &str| {
        flags(module, style) | busbar_plugin_sdk::auth::STYLE_PER_REQUEST
    };
    let got = bind_upstreams_for("plane", &views, &styles(), &op, &mask).unwrap();
    assert!(got[0].implicit.is_some());
    let own = got[1].auth.as_ref().unwrap();
    assert!(got[1].implicit.is_none());
    assert_eq!(&*own.instance, "upstream-c-outbound");
    assert!(!own.caller && own.scoped && own.per_request);
    assert_eq!(own.cache_max_s, Some(17));
}

#[test]
fn scoped_bindings_refuse_operator_names_in_the_internal_namespace() {
    let operator = [OperatorAuth {
        name: "\0upstream:1:a1:b",
        module: "oauth",
        style: Some("caller-connection"),
        settings_keys: Vec::new(),
    }];
    let refused = bind_upstreams_for("plane", &[], &styles(), &operator, &flags)
        .err()
        .expect("reserved operator name");
    assert!(refused.iter().any(|message| message.contains("reserved")));
    assert!(refused.iter().all(|message| !message.contains('\0')));
}

#[test]
fn scoped_bindings_keep_credential_mode_and_stdio_refusals() {
    let cfg = connection_form();
    let own = [UpstreamView {
        name: "c",
        auth: Some(&cfg),
        upstream_credentials: Some(UpstreamCreds::Own),
        stdio: false,
        url: None,
    }];
    assert!(bind_upstreams_for("plane", &own, &styles(), &[], &flags).is_err());
    let stdio = [UpstreamView {
        name: "c",
        auth: Some(&cfg),
        upstream_credentials: None,
        stdio: true,
        url: None,
    }];
    assert!(bind_upstreams_for("plane", &stdio, &styles(), &[], &flags).is_err());
}

#[test]
fn configured_member_dialect_selects_its_own_image_local_auth_row() {
    let providers = [provider("p", "openai")];
    let members = [
        member("models1", "p"),
        MemberView {
            wire_format: Some("anthropic"),
            ..member("models1", "p")
        },
    ];
    let (rows, styles) = (rows(), styles());
    let got = bind_providers(&plan(&members, &providers, &rows, &styles, &[])).unwrap();
    assert_eq!(got.by_attempt.len(), 2);
    assert_eq!(
        got.by_attempt
            .get(&("models1".into(), "p".into(), "anthropic".into()))
            .map(AsRef::as_ref),
        Some("p-anthropic-outbound")
    );
    assert!(got
        .implicit
        .iter()
        .any(|instance| instance.name.as_ref() == "p-anthropic-outbound"
            && instance.style.as_ref() == "api-key"));
}

/// P095-16 (docs/configuration.md, "Per-provider deployment overrides" and the deployment `auth` row):
/// a deployment `auth` that names no authored instance but a style word an admitted auth plugin
/// declares binds that style, as a catalog style does: core's implicit `<p>-outbound` with the
/// provider's api_key and forwarded keys.
#[test]
fn a_deployment_style_word_binds_the_style_as_the_catalog_style_does() {
    let mut p = provider("p", "openai");
    p.auth = ProviderAuth::Instance("bearer");
    p.scope = Some("s");
    let providers = [p];
    let members = [member("models1", "p")];
    let (rows, styles) = (rows(), styles());
    let got = bind_providers(&plan(&members, &providers, &rows, &styles, &[])).unwrap();
    assert_eq!(got.implicit.len(), 1);
    let one = &got.implicit[0];
    assert_eq!(
        (&*one.name, &*one.module, &*one.style),
        ("p-outbound", "hdr", "bearer")
    );
    assert!(matches!(&one.credential, CredentialFrom::ProviderApiKey(name) if &**name == "p"));
    assert_eq!(
        got.by_attempt.values().map(|v| &**v).collect::<Vec<_>>(),
        ["p-outbound"]
    );
}

/// An authored auth instance of the same name wins over the style word: the provider binds that
/// instance and core opens no implicit binding for it.
#[test]
fn an_authored_instance_named_like_a_style_word_wins() {
    let mut p = provider("p", "openai");
    p.auth = ProviderAuth::Instance("bearer");
    let providers = [p];
    let members = [member("models1", "p")];
    let (rows, styles) = (rows(), styles());
    let op = [OperatorAuth {
        name: "bearer",
        module: "hdr",
        style: Some("bearer"),
        settings_keys: Vec::new(),
    }];
    let got = bind_providers(&plan(&members, &providers, &rows, &styles, &op)).unwrap();
    assert!(got.implicit.is_empty());
    assert_eq!(
        got.by_attempt.values().map(|v| &**v).collect::<Vec<_>>(),
        ["bearer"]
    );
}

/// A deployment `auth` that is neither an authored instance nor a declared style stays an instance
/// name: no implicit binding is invented for it.
#[test]
fn an_unknown_deployment_auth_word_is_not_made_a_style() {
    let mut p = provider("p", "openai");
    p.auth = ProviderAuth::Instance("no-such-style");
    let providers = [p];
    let members = [member("models1", "p")];
    let (rows, styles) = (rows(), styles());
    let got = bind_providers(&plan(&members, &providers, &rows, &styles, &[])).unwrap();
    assert!(got.implicit.is_empty());
    assert_eq!(
        got.by_attempt.values().map(|v| &**v).collect::<Vec<_>>(),
        ["no-such-style"]
    );
}

/// PV2-SEC-IMPLICIT-ACCEPT: the catalog-styled `<p>-outbound` login binding takes
/// `providers.<p>.insecure_transport` only when it is handed the provider's `token_url`, the one endpoint config
/// load judged loopback for that acceptance. With no `token_url` the style dials an endpoint no config states
/// (e.g. jwt-bearer's service-account `token_uri`), so the binding gets no acceptance: verified TLS only.
#[test]
fn a_styled_login_binding_takes_the_providers_acceptance_only_with_a_token_url() {
    let (rows, styles) = (rows(), styles());
    let members = [member("models1", "p")];
    let acceptance = |token_url: Option<&'static str>| {
        let mut p = provider("p", "openai");
        p.auth = ProviderAuth::Style("caller-connection");
        p.token_url = token_url;
        let providers = [p];
        let got = bind_providers(&plan(&members, &providers, &rows, &styles, &[])).unwrap();
        assert_eq!(got.implicit.len(), 1);
        assert_eq!(&*got.implicit[0].name, "p-outbound");
        got.implicit[0].provider_acceptance.clone()
    };
    assert_eq!(
        acceptance(None),
        None,
        "no token_url: the login binding never takes the provider's acceptance"
    );
    assert_eq!(
        acceptance(Some("http://127.0.0.1:9/token")).as_deref(),
        Some("p"),
        "a token_url (judged loopback at load) takes it"
    );
}

/// Frame styles cannot present caller credentials (A1 design 4.5).
#[test]
fn a_frame_style_binding_refuses_passthrough_at_boot() {
    let cfg = connection_form();
    let views = [UpstreamView {
        name: "gh",
        auth: Some(&cfg),
        upstream_credentials: Some(UpstreamCreds::Passthrough),
        stdio: false,
        url: None,
    }];
    let framed = |_: &str, _: &str| {
        busbar_plugin_sdk::auth::STYLE_FRAME | busbar_plugin_sdk::auth::STYLE_PER_REQUEST
    };
    let refused = bind_upstreams(&views, &styles(), &[], &framed)
        .err()
        .expect("refused");
    assert_eq!(refused.len(), 1);
    assert!(refused[0].contains("`upstreams.gh.auth`"), "{refused:?}");
    assert!(refused[0].contains("STYLE_FRAME"), "{refused:?}");
}

#[test]
fn frame_auth_own_member_binding_is_admitted() {
    let cfg = connection_form();
    let views = [UpstreamView {
        name: "held",
        auth: Some(&cfg),
        upstream_credentials: Some(UpstreamCreds::Own),
        stdio: false,
        url: None,
    }];
    let framed = |_: &str, _: &str| {
        busbar_plugin_sdk::auth::STYLE_FRAME | busbar_plugin_sdk::auth::STYLE_PER_REQUEST
    };
    let bindings =
        bind_upstreams(&views, &styles(), &[], &framed).expect("frame styles bind held members");
    assert_eq!(bindings.len(), 1);
    let auth = bindings[0].auth.as_ref().unwrap();
    assert!(auth.per_request);
    assert!(!auth.caller);
}

#[test]
fn frame_auth_caller_member_binding_is_refused() {
    let cfg = connection_form();
    let views = [UpstreamView {
        name: "held",
        auth: Some(&cfg),
        upstream_credentials: Some(UpstreamCreds::Connection),
        stdio: false,
        url: None,
    }];
    let framed = |_: &str, _: &str| {
        busbar_plugin_sdk::auth::STYLE_FRAME
            | busbar_plugin_sdk::auth::STYLE_PER_REQUEST
            | STYLE_CALLER
    };
    let refused = bind_upstreams(&views, &styles(), &[], &framed)
        .err()
        .expect("caller frame styles are refused");
    assert_eq!(refused.len(), 1);
    assert!(refused[0].contains("STYLE_FRAME"));
}

/// D-CORE-KNOWS-KINDS: a plane's stated binding is bound as stated. Its style word is one core has never seen
/// (resolved only through the admitted auth image declaring it), its settings reach the instance config byte for
/// byte, and its credential is the provider entry's own `api_key` reference: the stated binding never carries or
/// names a secret value, so the plane never holds one.
#[test]
fn a_stated_binding_is_bound_opaque_with_the_providers_own_credential() {
    let settings = r#"{"zeta":[1,{"x":"y"}],"alpha":"keep order"}"#;
    let rows = vec![(
        "models",
        vec![ProtocolAuth {
            word: "word-core-never-saw".into(),
            style: "style-core-never-saw".into(),
            settings: Settings::Stated(settings.into()),
        }],
    )];
    let styles = vec![("some-auth-image", vec!["style-core-never-saw"])];
    let providers = [provider("p", "word-core-never-saw")];
    let members = [member("models1", "p")];
    let got = bind_providers(&plan(&members, &providers, &rows, &styles, &[])).unwrap();
    assert_eq!(got.implicit.len(), 1);
    let one = &got.implicit[0];
    assert_eq!(
        (&*one.name, &*one.module, &*one.style),
        (
            "p-word-core-never-saw-outbound",
            "some-auth-image",
            "style-core-never-saw"
        )
    );
    assert!(matches!(&one.credential, CredentialFrom::ProviderApiKey(name) if &**name == "p"));
    assert_eq!(
        one.config_json(Some(r#"{"$secret":7}"#)),
        format!(
            r#"{{"style":"style-core-never-saw","credential":{{"$secret":7}},"settings":{settings}}}"#
        )
    );
}

/// A stated style no admitted auth image declares refuses the implicit binding naming it, as an operator binding
/// of that style would be refused; a keyless provider takes no stated binding at all.
#[test]
fn a_stated_style_nobody_declares_refuses_and_a_keyless_provider_binds_nothing() {
    let rows = vec![(
        "models",
        vec![ProtocolAuth {
            word: "w".into(),
            style: "undeclared".into(),
            settings: Settings::Stated("{}".into()),
        }],
    )];
    let styles = styles();
    let providers = [provider("p", "w")];
    let members = [member("models1", "p")];
    let err = bind_providers(&plan(&members, &providers, &rows, &styles, &[]))
        .err()
        .unwrap();
    assert_eq!(err.len(), 1);
    assert!(err[0].contains("`auth.p-w-outbound`"), "{err:?}");
    assert!(err[0].contains("`undeclared`"), "{err:?}");

    let mut keyless = provider("p", "w");
    keyless.has_api_key = false;
    let providers = [keyless];
    let got = bind_providers(&plan(&members, &providers, &rows, &styles, &[])).unwrap();
    assert!(got.implicit.is_empty() && got.by_attempt.is_empty());
}

/// BYOK-MODEL rule 7 (designer 2A-sec P2): a refusal the member's outbound auth raises against the key the caller
/// presented is never read as "no key on the carrier" (which only the resolution point knows, before any call):
/// an auth refusal of that key is the key refused; anything else is no fact about the caller's key.
#[test]
fn an_outbound_auth_refusal_of_the_callers_key_is_never_read_as_no_key() {
    use busbar_plugin_sdk::fail::refused::{R_AUTH_REQUIRED, R_BAD_CREDENTIAL, R_POLICY};
    use native::{caller_outbound_refusal, CredentialRefusal};
    let refused = |code| busbar_ports::PortError::Refused {
        code,
        text: "refused".into(),
        error: None,
    };
    for code in [R_AUTH_REQUIRED, R_BAD_CREDENTIAL] {
        assert!(
            matches!(
                caller_outbound_refusal(refused(code)),
                CredentialRefusal::CallerKeyRefused
            ),
            "code {code}: the outbound auth refused the caller's key"
        );
    }
    assert!(matches!(
        caller_outbound_refusal(refused(R_POLICY)),
        CredentialRefusal::Port(_)
    ));
}
