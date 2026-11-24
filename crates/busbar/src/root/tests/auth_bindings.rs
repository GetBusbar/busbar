// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

/// A directory a test can state the whole truth of in one line.
struct Directory {
    revoked: Vec<String>,
}

impl RevocationView for Directory {
    fn is_revoked(&self, credential: &str) -> bool {
        self.revoked.iter().any(|r| r == credential)
    }
}

fn a_directory() -> Arc<Directory> {
    Arc::new(Directory {
        revoked: vec!["vk_gone".to_string()],
    })
}

#[test]
fn the_revocation_view_reads_the_same_directory() {
    let bindings = AuthBindings::new(a_directory() as Arc<dyn RevocationView>);
    let revocations = bindings
        .revocations()
        .expect("a bound directory is a revocation view");
    assert!(revocations.is_revoked("vk_gone"));
    assert!(!revocations.is_revoked("vk_1"));
}

#[test]
fn an_unbound_node_binds_no_authority() {
    let bindings = AuthBindings::without_directory();
    assert!(bindings.revocations().is_none());
}

/// What process start hands the kernel: the start stage publishes the admitted auth images'
/// operator claims (`publish_operator`, here over this build's linked images), then the root binds
/// the operator from them.
fn hand_in_the_root_words() {
    static PUBLISHED: std::sync::Once = std::sync::Once::new();
    PUBLISHED.call_once(|| {
        let process = crate::root::boot::images::process().expect("the process plugin resources");
        crate::root::boot::images::fixture(
            &process,
            &busbar_kernel::config::PluginsCfg {
                enabled: false,
                ..Default::default()
            },
        )
        .expect("the linked images describe")
        .publish_operator();
    });
    busbar_kernel::preflight::install_operator(crate::root::auth_bindings::operator_binding());
}

/// The operator words process start judges from this root's admitted rows (OPERATOR-FROM-ADMITTED-AUTH
/// §3.4): the linked operator row stating the operator fact.
fn operator_words() -> busbar_kernel_identity::operator::OperatorWords {
    hand_in_the_root_words();
    busbar_kernel_identity::operator::words()
}

#[test]
fn the_operator_provider_is_the_row_the_manifest_names() {
    let words = operator_words();
    assert!(
        !words.provider.is_empty(),
        "the manifest names an operator row"
    );
    assert_eq!(
        words.principal_id, "admin",
        "the principal the operator row states"
    );
}

fn operator_1_5_5() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../../../../testing/shadow-oracle/fixtures/law0/operator-1.5.5.json"
    ))
    .expect("the 1.5.5 operator fixture is JSON")
}

fn word_1_5_5(key: &str) -> String {
    operator_1_5_5()[key]
        .as_str()
        .unwrap_or_else(|| panic!("the 1.5.5 operator fixture states `{key}`"))
        .to_string()
}

#[test]
fn the_kernel_answers_to_the_root_words_once_handed_in() {
    hand_in_the_root_words();
    let words = operator_words();
    assert_eq!(
        words.provider,
        word_1_5_5("provider"),
        "1.5.5's operator word"
    );
    assert_eq!(
        words.principal_id,
        word_1_5_5("principal"),
        "1.5.5's operator principal"
    );
    assert_eq!(busbar_kernel::config::operator_provider(), words.provider);
    assert_eq!(
        busbar_kernel::config::operator_principal_id(),
        words.principal_id
    );

    // ADMIN-API r5 section 2.1: with `auth.admin_auth` absent the admin chain is `[<operator>, keys]`.
    assert_eq!(
        busbar_kernel::config::default_admin_auth_names(),
        [words.provider, "keys"]
    );
    assert_eq!(
        busbar_kernel::config::builtin_identity_providers(),
        ["keys", words.provider]
    );
}

#[test]
fn the_hook_name_word_space_is_the_terminals_the_operator_word_and_only_declared_words() {
    hand_in_the_root_words();
    let op = operator_words().provider;
    for word in busbar_kernel::config::RESERVED_HOOK_NAMES
        .iter()
        .copied()
        .chain([op])
    {
        assert!(
            busbar_kernel::config::is_reserved_hook_name(word),
            "`{word}` is reserved"
        );
    }
    assert!(
        !busbar_kernel::config::RESERVED_HOOK_NAMES.contains(&op),
        "the operator word is the root's, never the kernel's"
    );
    assert!(!busbar_kernel::config::is_reserved_hook_name(&format!(
        "{op}-2"
    )));

    // 1.5.5's whole hook-name word space: the terminals and the operator word are core's and the
    // root's; every other word of it is reserved only once an admitted hook image declares it.
    let want: Vec<String> = operator_1_5_5()["hook_word_space"]
        .as_array()
        .expect("the 1.5.5 hook-name word space")
        .iter()
        .map(|w| w.as_str().expect("a word").to_string())
        .collect();
    for word in busbar_kernel::config::RESERVED_HOOK_NAMES
        .iter()
        .copied()
        .chain([op])
    {
        assert!(
            want.iter().any(|w| w == word),
            "`{word}` is in 1.5.5's word space"
        );
    }
    for word in &want {
        if busbar_kernel::config::RESERVED_HOOK_NAMES.contains(&word.as_str()) || word == op {
            continue;
        }
        assert!(
            !busbar_kernel::config::is_reserved_hook_name(word)
                || crate::root::off_path::hooks::NATIVE.declares_word(word),
            "`{word}` is reserved though no admitted hook image declares it"
        );
    }
}

#[test]
fn the_shipped_config_needs_no_admin_token_to_boot() {
    let config_raw =
        std::fs::read_to_string(concat!(env!("BUSBAR_CORE_DIR"), "/../../config.yaml")).unwrap();
    assert!(
        !config_raw.contains("${BUSBAR_ADMIN_TOKEN}"),
        "the shipped config must not force a mandatory boot failure on unset BUSBAR_ADMIN_TOKEN"
    );
    assert!(
        config_raw.contains(&format!("admin_auth: [{}]", operator_words().provider)),
        "the shipped config guards the admin API with the root's operator credential"
    );
}

#[test]
fn the_operator_refusals_name_the_root_words() {
    let op = operator_words().provider;
    // A configured `token:` the build cannot answer: 1.5.5's "built WITHOUT the `auth-<op>`
    // feature" refusal went with the compiled-in operator (c1b9b9e234, OPERATOR-FROM-ADMITTED-AUTH
    // r3.1 OP-3); a 1.5 `token:` is now refused with its 1.6 remedy, at the definition it names.
    let unanswered = busbar_kernel_identity::operator::operator_token(op);
    assert!(
        unanswered.starts_with(&format!(
            "identity-providers.{op}: `token:` is the 1.5 operator credential"
        )),
        "{unanswered}"
    );
    assert!(
        unanswered.contains("docs/migration-1.6.md#operator-credential"),
        "{unanswered}"
    );
    let misplaced = busbar_kernel_identity::operator::misplaced_token(op, "keys");
    assert_eq!(
        misplaced,
        word_1_5_5("misplaced_token").replace("BUSBAR_ADMIN_TOKEN", "BUSBAR_OPERATOR_TOKEN"),
        "1.5.5's line, byte for byte except the example env name (1.6.0 renames it to the operator kind)"
    );
    assert!(
        misplaced.starts_with("auth chain entry 'keys' sets `token:`"),
        "{misplaced}"
    );
    assert!(
        misplaced.contains(&format!("built-in `{op}` module only")),
        "{misplaced}"
    );
    assert!(
        misplaced.contains(&format!(
            "- {op}: {{ token: {{ env: BUSBAR_OPERATOR_TOKEN }} }}"
        )),
        "{misplaced}"
    );
}

/// The operator's admin credential reference (`auth.admin_auth.<operator>.token`, written on the operator's
/// `identity-providers` definition) never boots open on a bad shape. A canonical `env` reference that states
/// no `settings.key` is refused by validation, naming the operator's definition and its `token:`; so is the
/// well-formed one: 1.6 takes the operator credential only as `settings: {sha256: ..}` (ADMIN-TOKEN-MIGRATE),
/// so no `token:` shape, well formed or not, is the credential a node boots with.
#[test]
fn the_operator_token_ref_is_checked_by_shape_only() {
    crate::dist_root_install::install();
    hand_in_the_root_words();
    let op = busbar_kernel::config::operator_provider();
    assert!(!op.is_empty(), "the root declares its operator credential");
    let refused = |token: serde_json::Value| -> Vec<String> {
        let mut document = serde_json::json!({
            "listen": "127.0.0.1:8080", "providers": {},
            "identity-providers": {},
            "auth": { "chain": ["keys"], "admin_auth": [op] },
        });
        document["identity-providers"][op] = serde_json::json!({ "module": op, "token": token });
        let deploy = busbar_kernel::config::deploy_from_deserializer(
            document,
            &crate::root::boot::axis_test_grammar(),
        )
        .expect("the operator definition parses");
        let cfg = busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the operator definition resolves");
        let boot_token = cfg
            .auth
            .as_ref()
            .and_then(|auth| auth.admin_auth.first())
            .and_then(|entry| entry.token.as_ref());
        assert!(
            boot_token.is_some(),
            "the reference is the operator's admin token (auth.admin_auth.{op}.token)"
        );
        busbar_kernel::config_validate::validate(&cfg)
            .expect_err("the operator's `token:` reference is refused at validation")
    };
    let names_the_token = |errors: &[String]| {
        errors
            .iter()
            .any(|e| e.contains(&format!("identity-providers.{op}")) && e.contains("`token:`"))
    };

    let keyless = refused(serde_json::json!({ "module": "env", "settings": {} }));
    assert!(
        names_the_token(&keyless),
        "an env reference without settings.key is refused naming the operator's token: {keyless:?}"
    );
    let well_formed = refused(serde_json::json!({
        "module": "env", "settings": { "key": "BUSBAR_TEST_NEVER_SET_ADMIN_TOKEN" }
    }));
    assert!(
        names_the_token(&well_formed),
        "a well-formed env reference is the 1.5 operator credential, refused with its remedy: {well_formed:?}"
    );
    assert!(
        well_formed
            .iter()
            .chain(&keyless)
            .all(|e| !e.contains("BUSBAR_TEST_NEVER_SET_ADMIN_TOKEN")),
        "the refusal never reads or echoes the variable"
    );
}

/// A pool member core cannot reach refuses the load, naming the member: a model whose provider is not
/// configured (by the config read), and a member whose provider states no `auth:` while its serving plane's
/// image states no outbound binding (D_PROTOCOL_AUTH) for the provider's protocol (by the provider bindings every config read runs
/// before any auth instance opens, `min3_provider_plan::capture`). A reachable member binds.
#[test]
fn a_member_that_cannot_be_reached_refuses_the_load_naming_it() {
    use busbar_kernel::auth_bindings::{
        bind_providers, MemberView, ProtocolAuth, ProviderAuth, ProviderPlan, ProviderView,
    };

    crate::dist_root_install::install();
    hand_in_the_root_words();
    // The member is the widget plane's own (ROOT-TERM-CUT): written in its `pools:` block and judged
    // by the read of the planes' members, which names where it is written.
    let grammar =
        busbar_kernel::config::Grammar::new(Default::default(), Default::default(), Vec::new())
            .with_items(vec![busbar_kernel::config::grammar::Item {
                kind: busbar_kernel::config::grammar::ItemKind::Section,
                name: "widget".to_owned(),
                module: "busbar-plane-widget".to_owned(),
                image: "linked".to_owned(),
                standing: busbar_kernel::config::grammar::Standing::Counts,
            }])
            .with_section_keys([("pools".to_owned(), "widget".to_owned())]);
    let document = serde_json::json!({
        "listen": "127.0.0.1:8080",
        "providers": {},
        "pools": { "models": { "m": { "provider": "q" } } },
        "auth": { "chain": [] },
    });
    let unknown = match busbar_kernel::config::deploy_from_deserializer(document, &grammar) {
        Err(refused) => refused.to_string(),
        Ok(deploy) => match busbar_kernel::config::resolve_with_provider_planes(
            &deploy,
            &Default::default(),
            &[
                busbar_kernel::plane_driver::provider_catalog::ProviderPlane {
                    instance: "widget".into(),
                    image: "busbar-plane-widget".into(),
                    protocols: ["dialect-a".to_owned()].into(),
                    schema: r#"{"type":"object","additionalProperties":false}"#.into(),
                    member_paths: vec!["/models/*".into()],
                    group_paths: vec!["/*".into()],
                    words: busbar_contract::member_set::MemberSetWords {
                        set: "pool",
                        sets: "pools",
                        member: "model",
                        members: "models",
                    },
                    want_keys: vec!["context_max".into()],
                    settings_schema: Some(LLM_SETTINGS_SCHEMA.into()),
                    caller_carriers: Vec::new(),
                },
            ],
        ) {
            Err(refused) => refused.join("; "),
            Ok(resolved) => busbar_kernel::config_validate::validate(&resolved.config)
                .expect_err("a model whose provider is unknown refuses the load")
                .join("; "),
        },
    };
    assert!(
        unknown.contains("model 'm'")
            && unknown.contains("pools.models.m.provider")
            && unknown.contains("unknown provider 'q'"),
        "the refusal names the member and its provider: {unknown}"
    );

    let rows = vec![(
        "widget",
        vec![ProtocolAuth {
            word: "dialect-a".into(),
            style: "bearer".into(),
            settings: busbar_contract::config::outbound_styles::Settings::Stated(
                r#"{"own":{},"passthrough":{},"families":[],"protocol":"dialect-a"}"#.into(),
            ),
        }],
    )];
    let styles: Vec<(&str, Vec<&str>)> = vec![("hdr", vec!["bearer", "api-key"])];
    let bind = |protocol: &str| {
        let members = [MemberView {
            member: "m",
            plane: "widget",
            image: "widget",
            provider: "p",
            wire_format: None,
        }];
        let providers = [ProviderView {
            name: "p",
            protocol,
            base_url: None,
            auth: ProviderAuth::None,
            has_api_key: true,
            token_url: None,
            scope: None,
            subject: None,
        }];
        bind_providers(&ProviderPlan {
            members: &members,
            providers: &providers,
            rows: &rows,
            styles: &styles,
            operator: &[],
        })
        .map(|_| ())
    };
    let unreached = bind("dialect-b").expect_err("no presentation reaches the member");
    assert!(
        unreached.iter().any(|e| e.contains("member 'm'")
            && e.contains("provider 'p'")
            && e.contains("no `auth:`")
            && e.contains("'dialect-b'")),
        "the refusal names the member, its provider and the dialect: {unreached:?}"
    );
    bind("dialect-a").expect("a member its plane's dialect presentation reaches binds");
}

/// The llm plane's settings schema, as much of it as says which member keys are the plane's own: a
/// model owns `upstream_model` (its far-end name), `default_max_tokens`, `reasoning` and
/// `prompt_caching`; a pool member owns `reasoning`.
const LLM_SETTINGS_SCHEMA: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;
