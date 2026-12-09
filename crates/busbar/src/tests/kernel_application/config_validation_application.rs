// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Exact ordinary config-validation cases under the real distribution registration.
use busbar_kernel::config::{self, RootCfg};
use busbar_kernel::config_validate::*;
use std::collections::HashMap;

// Ordinary distribution validation uses the same admitted secret and auth owners as --validate.
pub(crate) fn validate(cfg: &RootCfg) -> Result<(), Vec<String>> {
    validate_with_unset(cfg, &[])
}

/// The images these fixtures' validation admits: the linked images beside the actual application
/// Store the fixtures select with `store.module`, staged once per process and signed by the
/// publisher its trusted `plugins:` block names. Building the registry resolves `store.module`
/// against the admitted images, as boot and `--validate` do, so the Store must be admitted.
fn validation_plugins() -> &'static config::PluginsCfg {
    static PLUGINS: std::sync::OnceLock<config::PluginsCfg> = std::sync::OnceLock::new();
    PLUGINS.get_or_init(|| {
        let directory = crate::root::test_plugins::scratch("config-validation-store");
        crate::root::test_plugins::stage(&directory, &[crate::root::test_plugins::STORE_IMAGE]);
        crate::root::test_plugins::trusted_config(&directory)
    })
}

fn validate_with_unset(cfg: &RootCfg, unset: &[String]) -> Result<(), Vec<String>> {
    let process = crate::root::boot::images::process().map_err(|why| vec![why])?;
    let images = crate::root::boot::images::prepare(
        &process,
        &config::grammar::PhaseOneIn::of(validation_plugins()),
    )
    .map_err(|why| vec![why.0])?;
    let guard = crate::root::connector::dest_judge(cfg).guard().clone();
    // A dedicated thread also supports callers already running on a Tokio runtime. Carry
    // the subscriber across it so semantic advisories still reach the caller's capture.
    let dispatch = tracing::dispatcher::get_default(Clone::clone);
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                tracing::dispatcher::with_default(&dispatch, || {
                    let runtime = tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(1)
                        .enable_all()
                        .build()
                        .expect("the validation runtime builds");
                    runtime.block_on(async {
                        let opened = crate::root::min3_boot::ValidateOpened::open(
                            &process,
                            images.images,
                            cfg,
                            guard,
                        )
                        .await
                        .map_err(|why| vec![why])?;
                        busbar_kernel::config_validate::validate_with_unset(cfg, unset)?;
                        // Provider destinations use the linked transport carriers, as --validate does.
                        let rows: std::sync::Arc<dyn busbar_contract::plugin_rows::PluginRows> =
                            std::sync::Arc::new(crate::root::loader::PluginRegistry::empty());
                        validate_provider_destinations(cfg, unset, &|target| {
                            crate::root::boot::locate_provider_destination(&rows, target)
                        })?;
                        let refusals = opened.outbound_refusals(cfg, unset).await;
                        if refusals.is_empty() {
                            Ok(())
                        } else {
                            Err(refusals)
                        }
                    })
                })
            })
            .join()
            .expect("the validation thread completes")
    })
}

const MAX_DURATION_SECS: u64 = 30 * 365 * 86_400;
const MAX_DURATION_MS: u64 = MAX_DURATION_SECS * 1_000;

/// A core-only configuration: core's own sections, no plane block. Models and pools are the llm
/// plane's (its `pools:` block, ROOT-TERM-CUT); a case that needs them reads a [`Doc`].
pub(crate) fn make_root_cfg(providers: HashMap<String, config::ProviderCfg>) -> RootCfg {
    crate::dist_root_install::install();
    crate::root::test_plugins::bind_operator();
    let axis = crate::root::native_secrets::linked_for_tests();
    let grammar = config::Grammar::new(axis.sugars(), Default::default(), Vec::new())
        .with_secret_sources(axis.sources())
        .bind_secret_instances(&Default::default())
        .expect("the linked shorthand instances bind");
    config::RootCfg {
        login_limits: Default::default(),
        plane_defs: Default::default(),
        plane_sections: Default::default(),
        grammar: config::GrammarField::bound(grammar),
        min3: Default::default(),
        plugin_breakers: Default::default(),
        listen: busbar_kernel::config::DEFAULT_LISTEN_ADDR.into(),
        listen_explicit: false,

        endpoint_resources: Default::default(),
        issuer: None,
        public_url: None,
        log: None,
        tls: None,
        admin_listen: busbar_kernel::config::DEFAULT_ADMIN_LISTEN_ADDR.to_string(),
        admin_tls: None,
        // #359 SEC-L1: both root listeners serve plaintext here, so the fixtures write the explicit acceptance.
        listener_acceptances: busbar_kernel::config::listener_acceptance::ListenerAcceptances {
            listen: Some(fixture_plaintext()),
            admin_listen: Some(fixture_plaintext()),
            inert: Vec::new(),
        },
        // #358: the open posture is written explicitly; omission is refused.
        auth: Some(config::AuthCfg::default_none()),

        providers: providers
            .into_iter()
            .map(|(name, p)| (name, p.into()))
            .collect(),
        rate_card: None,
        hooks: HashMap::new(),
        admin_auth: config::default_admin_auth_names(),
        groups: std::collections::BTreeMap::new(),
        plane_fees: Default::default(),
        plane_expected_units: Default::default(),
        store: Some(config::StoreCfg {
            module: {
                let path = crate::root::test_plugins::application_store_library();
                crate::root::test_plugins::native_image(&path).name
            },
            settings: Default::default(),
            insecure_transport: None,
            private_reach: None,
        }),
        secrets: std::collections::BTreeMap::new(),
        global_hooks: Vec::new(),
        blocked_metadata_hosts: Vec::new(),
        allow_metadata_hosts: Vec::new(),
        allow_all_metadata: false,
        guard: Default::default(),
        outbound_tls: Default::default(),
        proxy_resolution: Default::default(),
        limits: config::LimitsResolved::default(),
        export: Default::default(),
        identity_providers: Default::default(),
        operator_overlay_names: Default::default(),
        operator_file_defs: None,
        export_defs: Default::default(),
    }
}

fn make_root_cfg_with_blocked(
    providers: HashMap<String, config::ProviderCfg>,
    blocked_metadata_hosts: Vec<String>,
) -> RootCfg {
    let mut cfg = make_root_cfg(providers);
    cfg.blocked_metadata_hosts = blocked_metadata_hosts;
    cfg
}

pub(crate) fn make_provider(
    protocol: &str,
    base_url: &str,
    api_key_env: &str,
) -> config::ProviderCfg {
    let mut error_map = std::collections::HashMap::new();
    error_map.insert("400".to_string(), "client_error".to_string());

    config::ProviderCfg {
        protocol: protocol.into(),
        base_url: base_url.into(),

        api_key: crate::distribution::config_validation_application::source_fill(api_key_env),
        health: None,
        error_map,
        path: None,
        path_base: None,
        token_url: None,
        scope: None,
        subject: None,
        auth: None,
        allow_metadata_hosts: Vec::new(),
        options: Default::default(),
    }
}

fn shipped_protocol(nth: usize) -> &'static str {
    crate::dist_root_install::install();
    crate::dist_root_install::llm_dialects()
        .into_iter()
        .nth(nth)
        .unwrap_or_else(|| {
            panic!(
                "the actual distribution ships fewer than {} dialects",
                nth + 1
            )
        })
}

pub(crate) fn proto_a() -> &'static str {
    shipped_protocol(0)
}
fn proto_b() -> &'static str {
    shipped_protocol(1)
}

/// One model of the llm plane's `pools.models` (the 1.5.5 `models.<name>` entry, unchanged), with a
/// lane of `max_concurrent` slots.
pub(crate) fn make_model(provider: &str, max_concurrent: usize) -> serde_json::Value {
    let mut m = make_model_unbounded(provider);
    m["max_concurrent"] = serde_json::json!(max_concurrent);
    m
}

/// One model of the llm plane's `pools.models` that states no `max_concurrent` (unbounded).
fn make_model_unbounded(provider: &str) -> serde_json::Value {
    serde_json::json!({ "provider": provider })
}

/// One pool of the llm plane's `pools:` block: its members, read with core's group grammar.
pub(crate) fn make_pool(members: Vec<serde_json::Value>) -> serde_json::Value {
    serde_json::json!({ "members": members })
}

/// One member of a pool: the model it names, at weight 1.
pub(crate) fn make_member(model: &str) -> serde_json::Value {
    serde_json::json!({ "model": model, "weight": 1 })
}

fn make_auth_chain(
    modules: &[&str],
    _upstream: busbar_kernel::auth::UpstreamCreds,
) -> config::AuthCfg {
    let mut auth = config::AuthCfg::default_none();
    auth.chain = modules
        .iter()
        .map(|m| config::AuthChainEntry::bare(*m))
        .collect();

    if modules.contains(&busbar_kernel::config::KEYS_MODULE) {
        auth.signing_key = Some(
            crate::distribution::config_validation_application::source_fill("BUSBAR_SIGNING_KEY"),
        );
        auth.admin_auth = operator_mint_path();
    }
    auth
}

/// The usable mint path of a keys chain: the linked operator credential, bound, with its 1.6
/// settings `{sha256: ..}` (`admin_auth: []` is refused at boot, ADMIN-API-1.6-ONE-MODEL §8.1.1).
fn operator_mint_path() -> Vec<config::AuthChainEntry> {
    busbar_kernel::preflight::install_operator(crate::root::auth_bindings::operator_binding());
    let mut operator = config::AuthChainEntry::bare(config::operator_provider());
    operator.settings = serde_json::from_value(serde_json::json!({
        "sha256": busbar_kernel::test_hooks::operator::SETTINGS_SHA256
    }))
    .expect("the operator settings object");
    vec![operator]
}

fn make_breaker(
    base_cooldown_secs: u64,
    max_cooldown_secs: u64,
    trip: Option<config::BreakerTripConfig>,
) -> config::BreakerCfg {
    config::BreakerCfg {
        base_cooldown_secs,
        max_cooldown_secs,
        trip,
    }
}

fn make_trip(
    mode: config::BreakerTripMode,
    window_secs: u64,
    threshold: f64,
    min_requests: usize,
    consecutive_n: u32,
) -> config::BreakerTripConfig {
    config::BreakerTripConfig {
        mode,
        window_secs,
        threshold,
        min_requests,
        consecutive_n,
    }
}

/// The one provider every core-only case configures.
pub(crate) fn valid_providers() -> HashMap<String, config::ProviderCfg> {
    let mut providers = HashMap::new();
    providers.insert(
        "myprovider".to_string(),
        make_provider(proto_a(), "https://api.example.com", "API_KEY"),
    );
    providers
}

/// `valid_providers()` with the llm plane's block holding one model (`mymodel`, 10 slots) and one
/// pool over it (`mypool`).
pub(crate) fn valid_doc() -> Doc {
    Doc::new()
        .provider("myprovider", proto_a(), "https://api.example.com")
        .model("mymodel", make_model("myprovider", 10))
        .pool("mypool", make_pool(vec![make_member("mymodel")]))
}

/// The provider planes the linked images describe, read as boot reads them (the start stage's
/// prepare of the linked images; `dist_root_install::provider_dialects` reads the same list).
pub(crate) fn linked_provider_planes(
) -> Vec<busbar_kernel::plane_driver::provider_catalog::ProviderPlane> {
    static PLANES: std::sync::OnceLock<
        Vec<busbar_kernel::plane_driver::provider_catalog::ProviderPlane>,
    > = std::sync::OnceLock::new();
    PLANES
        .get_or_init(|| {
            crate::dist_root_install::install();
            let process =
                crate::root::boot::images::process().expect("the process plugin resources");
            let plugins = config::PluginsCfg {
                enabled: false,
                ..Default::default()
            };
            let files = crate::root::boot::images::prepare(
                &process,
                &config::grammar::PhaseOneIn::of(&plugins),
            )
            .map_err(|refusal| refusal.0)
            .expect("the linked images prepare as the start stage prepares them");
            crate::root::min3_provider_plan::descriptors(&files)
                .expect("the linked plane images describe their provider planes")
        })
        .clone()
}

/// `document` read as boot reads config.yaml: typed under the linked images' prepared read (their
/// grammar and their provider planes), so a configuration resolved from it carries the provider
/// catalogs its plane blocks resolve to (the llm plane's models and pools are served from them).
pub(crate) fn boot_read(document: serde_json::Value) -> Result<config::DeployCfg, Vec<String>> {
    let plugins = config::PluginsCfg {
        enabled: false,
        ..Default::default()
    };
    read_admitted_under(document, &plugins)
}

/// The boot read of a deployment that is built under `plugins`: the document states that very
/// plugin policy, and its read is admitted under it, so the build judges the policy its read
/// was admitted under (a read admitted under another policy is refused at build).
pub(crate) fn boot_read_under(
    mut document: serde_json::Value,
    plugins: &config::PluginsCfg,
) -> Result<config::DeployCfg, Vec<String>> {
    if document.get("plugins").is_none() {
        document["plugins"] =
            serde_json::to_value(crate::root::test_plugins::config_document(plugins))
                .map_err(|e| vec![e.to_string()])?;
    }
    read_admitted_under(document, plugins)
}

fn read_admitted_under(
    document: serde_json::Value,
    plugins: &config::PluginsCfg,
) -> Result<config::DeployCfg, Vec<String>> {
    crate::dist_root_install::install();
    crate::root::test_plugins::bind_operator();
    let process = crate::root::boot::images::process().expect("the process plugin resources");
    let input = config::grammar::PhaseOneIn::of(plugins);
    let read = crate::root::boot::images::prepare(&process, &input)
        .and_then(|images| images.prepared_read(&input))
        .map(std::sync::Arc::new)
        .map_err(|refusal| vec![refusal.0])?;
    let mut deploy = config::deploy_from_deserializer(document, read.grammar())
        .map_err(|e| vec![e.to_string()])?;
    read.attach(&mut deploy).map_err(|e| vec![e])?;
    Ok(deploy)
}

/// A deployment in the 1.6.0 shape (ROOT-TERM-CUT), written as an operator writes config.yaml:
/// core's sections (`providers`, `hooks`, `groups`, `auth`, ...) beside the llm plane's root block
/// `pools:`, which holds the plane's `models`, its pools, and core's reserved words of that block
/// (`hooks`, `upstream_credentials`, `rate_card`, `fees`). Read under the linked grammar, resolved
/// against the linked provider planes, and validated, as boot and `--validate` do.
#[derive(Clone)]
pub(crate) struct Doc {
    /// The `providers:` deployment entries (the connection library).
    providers: serde_json::Map<String, serde_json::Value>,
    /// The provider catalog (`providers.yaml`) the entries resolve against.
    defs: HashMap<String, config::ProviderDef>,
    /// The llm plane's `pools:` block.
    block: serde_json::Map<String, serde_json::Value>,
    /// Every other top-level key.
    root: serde_json::Map<String, serde_json::Value>,
}

impl Doc {
    /// The fixture core sections every case shares: both root listeners' written plaintext
    /// acceptance (#359 SEC-L1), the explicit open auth posture (#358) and the linked store.
    pub(crate) fn new() -> Self {
        crate::dist_root_install::install();
        crate::root::test_plugins::bind_operator();
        let plaintext = serde_json::json!({
            "accept": ["plaintext"], "reason": "test fixture listener"
        });
        let store = {
            let path = crate::root::test_plugins::application_store_library();
            crate::root::test_plugins::native_image(&path).name
        };
        let serde_json::Value::Object(root) = serde_json::json!({
            "listen_insecure_transport": plaintext,
            "admin_listen_insecure_transport": plaintext,
            "auth": crate::root::test_plugins::operator_auth(), "identity-providers": crate::root::test_plugins::operator_identity_providers(),
            "store": { "module": store },
        }) else {
            unreachable!("a JSON object literal")
        };
        Self {
            providers: serde_json::Map::new(),
            defs: HashMap::new(),
            block: serde_json::Map::new(),
            root,
        }
    }

    /// A provider entry `name` of `protocol` at `base_url`, keyed by the unset variable `API_KEY`,
    /// with the fixture catalog's one error-map row (as [`make_provider`] writes it).
    pub(crate) fn provider(self, name: &str, protocol: &str, base_url: &str) -> Self {
        self.provider_mapping(name, protocol, base_url, ("400", "client_error"))
    }

    /// As [`Doc::provider`], with the catalog's one error-map row `(code, class)` as given.
    pub(crate) fn provider_mapping(
        mut self,
        name: &str,
        protocol: &str,
        base_url: &str,
        (code, class): (&str, &str),
    ) -> Self {
        let def: config::ProviderDef = busbar_contract::yaml::from_str(&format!(
            "protocol: {protocol}\nbase_url: \"{base_url}\"\nerror_map:\n  \"{code}\": {class}\n"
        ))
        .expect("the fixture provider definition parses");
        self.defs.insert(name.to_string(), def);
        self.providers.insert(
            name.to_string(),
            serde_json::json!({ "api_key": { "env": "API_KEY" } }),
        );
        self
    }

    /// The block's model `name`.
    pub(crate) fn model(mut self, name: &str, model: serde_json::Value) -> Self {
        let models = self
            .block
            .entry("models")
            .or_insert_with(|| serde_json::json!({}));
        models[name] = model;
        self
    }

    /// The block's pool `name`.
    pub(crate) fn pool(self, name: &str, pool: serde_json::Value) -> Self {
        self.block(name, pool)
    }

    /// Any other key of the block (`rate_card`, `fees`, `hooks`, `upstream_credentials`, ...).
    pub(crate) fn block(mut self, key: &str, value: serde_json::Value) -> Self {
        self.block.insert(key.to_string(), value);
        self
    }

    /// A core section of the document (`hooks`, `groups`, ...), beside the llm plane's block.
    pub(crate) fn section(mut self, key: &str, value: serde_json::Value) -> Self {
        self.root.insert(key.to_string(), value);
        self
    }

    /// The document as an operator writes it.
    pub(crate) fn document(&self) -> serde_json::Value {
        let mut doc = self.root.clone();
        doc.insert(
            "providers".into(),
            serde_json::Value::Object(self.providers.clone()),
        );
        if !self.block.is_empty() {
            doc.insert(
                "pools".into(),
                serde_json::Value::Object(self.block.clone()),
            );
        }
        serde_json::Value::Object(doc)
    }

    /// The document read and resolved: every refusal of the read or the resolve.
    pub(crate) fn read(&self) -> Result<config::ResolvedConfig, Vec<String>> {
        let deploy = boot_read(self.document())?;
        config::resolve_with_provider_planes(&deploy, &self.defs, &linked_provider_planes())
    }

    /// The resolved configuration of a document that reads and resolves.
    pub(crate) fn cfg(&self) -> RootCfg {
        match self.read() {
            Ok(resolved) => resolved.config,
            Err(errors) => panic!("the fixture document resolves: {errors:?}"),
        }
    }

    /// The verdict boot and `--validate` give: every refusal of the read and the resolve, else
    /// every refusal of validation.
    pub(crate) fn refusals(&self) -> Result<(), Vec<String>> {
        validate(&self.read()?.config)
    }

    /// The verdict `--validate` gives over the linked plane image: core's refusals, else the plane's
    /// own dry-run check of its block (`ValidateOpened::plane_refusals`), which is where the llm
    /// plane refuses what only it owns (reserved model and pool names, `max_requests`, ...).
    pub(crate) fn plane_refusals(&self) -> Result<(), Vec<String>> {
        let cfg = self.read()?.config;
        validate(&cfg)?;
        let process = crate::root::boot::images::process().expect("the process plugin resources");
        let images = crate::root::boot::images::prepare(
            &process,
            &config::grammar::PhaseOneIn::of(validation_plugins()),
        )
        .map_err(|refusal| vec![refusal.0])?;
        let guard = crate::root::connector::dest_judge(&cfg).guard().clone();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("the validation runtime builds");
        runtime.block_on(async {
            let opened = crate::root::min3_boot::ValidateOpened::open(
                &process,
                images.images.clone(),
                &cfg,
                guard,
            )
            .await
            .map_err(|refused| vec![refused])?;
            let refusals = opened.plane_refusals(&cfg, &images).await;
            if refusals.is_empty() {
                Ok(())
            } else {
                Err(refusals)
            }
        })
    }

    /// The member sets the llm plane's block holds, as the one reader reads them (its `D_GROUP_PATH`
    /// and `D_UPSTREAM_PATH` pointers, `/*` and `/models/*`, in its words).
    pub(crate) fn groups(
        &self,
    ) -> std::collections::BTreeMap<String, busbar_kernel::config::member_sets::MemberSetCfg> {
        let block: busbar_contract::yaml::Value =
            busbar_contract::yaml::to_value(serde_json::Value::Object(self.block.clone()))
                .expect("the block is YAML");
        let decl = busbar_kernel::config::member_sets::MemberSetDecl {
            instance: "llm",
            root_term: "pools",
            member_paths: &LLM_MEMBER_PATHS,
            set_paths: &LLM_GROUP_PATHS,
            scope_kinds: &["pool"],
            words: busbar_contract::member_set::MemberSetWords {
                set: "pool",
                sets: "pools",
                member: "model",
                members: "models",
            },
            want_keys: &["context_max"],
        };
        busbar_kernel::config::member_sets::read_sets(&block, &decl, &|key: &str| {
            key == "reasoning"
        })
        .unwrap_or_else(|why| panic!("{why:?}"))
    }
}

#[path = "validate_caller_upstreams.rs"]
mod validate_caller_upstreams;

/// The llm plane's group pointers (plane-llm describe, D_GROUP_PATH; NEEDS 780).
pub(crate) const LLM_GROUP_PATHS: [&str; 1] = ["/*"];
/// The llm plane's member pointers (plane-llm describe, D_UPSTREAM_PATH; NEEDS 780).
pub(crate) const LLM_MEMBER_PATHS: [&str; 1] = ["/models/*"];

#[test]
fn test_validate_rejects_non_https_base_url() {
    for (bad, fragment) in [
        (
            "http://api.example.com",
            "must use a secure connection for a public host",
        ),
        (
            "file:///etc/shadow",
            "BUSBAR-3132: provider 'p' base_url claim 'file': scheme `file` is not one core dials: the accepted schemes are `http` and `https`. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3132",
        ),
        (
            "",
            "BUSBAR-3132: provider 'p' base_url claim '<missing>': the destination has no scheme: it must begin with one of `http` and `https`. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3132",
        ),
    ] {
        let mut providers = HashMap::new();
        providers.insert("p".to_string(), make_provider(proto_a(), bad, "API_KEY"));
        let cfg = make_root_cfg(providers);
        let errs = validate(&cfg)
            .unwrap_err_or_default(format!("non-https base_url '{bad}' must fail validation"));
        assert!(
            errs.iter()
                .any(|e| e.contains(fragment) && e.contains("provider 'p' base_url")),
            "expected a scheme error ('{fragment}') for '{bad}'; got: {errs:?}"
        );
    }

    let mut providers = HashMap::new();
    providers.insert(
        "p".to_string(),
        make_provider(
            proto_a(),
            "http://169.254.169.254/latest/meta-data/",
            "API_KEY",
        ),
    );
    let cfg = make_root_cfg(providers);
    let errs =
        validate(&cfg).unwrap_err_or_default("http IMDS base_url must fail validation".into());
    assert!(
        errs.iter()
            .any(|e| e.contains("blocked cloud-metadata host") && e.contains("169.254.169.254")),
        "expected a metadata-host error for the http IMDS literal; got: {errs:?}"
    );
}

#[test]
fn test_validate_accepts_a_private_or_loopback_literal_base_url() {
    for url in [
        "http://127.0.0.1:11434",
        "http://\x310.1.2.3/",
        "http://\x3192.168.1.5:8080/v1",
        "http://[::1]:8080",
        "https://\x3172.16.0.9",
    ] {
        let mut providers = HashMap::new();
        providers.insert("p".to_string(), make_provider(proto_a(), url, "API_KEY"));
        let cfg = make_root_cfg(providers);
        assert!(
            validate(&cfg).is_ok(),
            "a private or loopback literal base_url validates, as in 1.5.5: {url}"
        );
    }
}

#[test]
fn test_validate_accepts_https_base_url() {
    let mut providers = HashMap::new();
    providers.insert(
        "p".to_string(),
        make_provider(proto_a(), "https://api.example.com", "API_KEY"),
    );
    let cfg = make_root_cfg(providers);
    assert!(validate(&cfg).is_ok(), "an https base_url must validate");
}

// `max_concurrent: 0` (BUSBAR-busbar-plane-models-3102) is the llm plane's refusal of its own block since ROOT-TERM-CUT:
// plane-llm `pools_block::the_plane_refuses_what_core_refused` ("model 'claude' has max_concurrent: 0").

/// GAP (no plane-llm case yet, NEEDS 925): the plane's refusal of an oversized `max_concurrent`,
/// read through the path boot and `--validate` take.
#[test]
fn test_validate_rejects_oversized_max_concurrent() {
    let doc = Doc::new()
        .provider("myprovider", proto_a(), "https://api.example.com")
        .model(
            "hugemodel",
            make_model("myprovider", tokio::sync::Semaphore::MAX_PERMITS + 1),
        )
        .model("bigbutok", make_model("myprovider", 5_000_000))
        .model(
            "boundarymodel",
            make_model("myprovider", tokio::sync::Semaphore::MAX_PERMITS),
        );
    let errs = doc
        .plane_refusals()
        .expect_err("an oversized max_concurrent must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("hugemodel") && e.contains("max_concurrent")),
        "expected an oversized max_concurrent error for 'hugemodel'; got: {errs:?}"
    );
    assert!(
        !errs.iter().any(|e| e.contains("bigbutok")),
        "a large-but-not-panic-triggering max_concurrent must not newly become an error: {errs:?}"
    );
    assert!(
        !errs.iter().any(|e| e.contains("boundarymodel")),
        "a max_concurrent at the exact Semaphore::MAX_PERMITS boundary must not error; got: {errs:?}"
    );
}

#[test]
fn test_validate_accepts_omitted_max_concurrent() {
    Doc::new()
        .provider("myprovider", proto_a(), "https://api.example.com")
        .model("unbounded", make_model_unbounded("myprovider"))
        .refusals()
        .expect("a model omitting max_concurrent must validate (unbounded is the default)");
}

// `limits.reasoning_effort_budgets` (zero or non-ascending rungs) and `limits.default_max_tokens: 0`
// (BUSBAR-3117) are the llm plane's refusals of its own `pools.limits` (ROOT-TERM-CUT, KR-I7):
// plane-llm `pools_block::the_plane_refuses_what_core_refused`, under its own `BUSBAR-busbar-plane-models-NNNN` codes.

/// A member's `attempt_timeout_ms: 0` is core's group grammar (BUSBAR-3105). A model's own
/// `attempt_timeout_ms: 0` (BUSBAR-busbar-plane-models-3102) is the llm plane's refusal of its block: plane-llm
/// `pools_block::the_plane_refuses_what_core_refused` ("model 'claude' has attempt_timeout_ms: 0").
#[test]
fn test_validate_rejects_zero_attempt_timeout_ms() {
    let mut positive = make_model("myprovider", 10);
    positive["attempt_timeout_ms"] = serde_json::json!(5000);
    let mut zero_member = make_member("okcap");
    zero_member["attempt_timeout_ms"] = serde_json::json!(0);
    let mut ok_member = make_member("nocap");
    ok_member["attempt_timeout_ms"] = serde_json::json!(200);
    let doc = Doc::new()
        .provider("myprovider", proto_a(), "https://api.example.com")
        .model("okcap", positive)
        .model("nocap", make_model("myprovider", 10))
        .pool("mypool", make_pool(vec![zero_member, ok_member]));

    let errs = doc
        .refusals()
        .expect_err("attempt_timeout_ms: 0 must fail validation");
    assert!(
        errs.iter().any(|e| e.contains("mypool")
            && e.contains("okcap")
            && e.contains("attempt_timeout_ms: 0")),
        "expected a member-level attempt_timeout_ms:0 error for pool 'mypool' member 'okcap'; got: {errs:?}"
    );
    assert!(
        !errs
            .iter()
            .any(|e| e.contains("attempt_timeout_ms") && e.contains("nocap")),
        "None / positive attempt_timeout_ms must not error; got: {errs:?}"
    );
}

/// The refusal is the llm plane's (plane-llm `pools_block::the_plane_refuses_what_core_refused`,
/// "model 'claude' has max_requests: 0"). GAP (NEEDS 925): no plane-llm case holds that it is the
/// ONLY refusal and that `-1` and a positive cap are accepted; this case holds it on the path boot
/// and `--validate` take.
#[test]
fn test_validate_rejects_zero_max_requests() {
    let mut zero = make_model("myprovider", 10);
    zero["max_requests"] = serde_json::json!(0);
    let mut positive = make_model("myprovider", 10);
    positive["max_requests"] = serde_json::json!(100);
    let doc = Doc::new()
        .provider("myprovider", proto_a(), "https://api.example.com")
        .model("zeroreq", zero)
        .model("unlimited", make_model("myprovider", 10))
        .model("capped", positive);

    let errs = doc
        .plane_refusals()
        .expect_err("max_requests: 0 must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("zeroreq") && e.contains("max_requests: 0")),
        "expected a max_requests:0 error for 'zeroreq'; got: {errs:?}"
    );

    assert_eq!(
        errs.len(),
        1,
        "only the zero lane must error; got: {errs:?}"
    );
    assert!(
        !errs
            .iter()
            .any(|e| e.contains("'unlimited'") || e.contains("'capped'")),
        "a -1 (unlimited) or positive max_requests must not error; got: {errs:?}"
    );
}

#[test]
fn test_localhost_is_allowed_by_default() {
    for ok in [
        "https://localhost/",
        "https://localhost:11434/",
        "https://LOCALHOST/v1",
        "https://localhost./",
        "https://localhost.:443/api",
        "http://localhost:11434/",
    ] {
        assert!(
            ssrf_blocked_host(ok, &[], false, &[]).is_none(),
            "expected '{ok}' to be allowed (localhost is a local-model target, not metadata)"
        );
    }

    let mut providers = HashMap::new();
    providers.insert(
        "p".to_string(),
        make_provider(proto_a(), "https://localhost:11434/", "API_KEY"),
    );
    let cfg = make_root_cfg(providers);
    assert!(
        validate(&cfg).is_ok(),
        "a localhost base_url must validate with no flag; got: {:?}",
        validate(&cfg)
    );
}

// A pool named like a model (BUSBAR-3104) is the llm plane's refusal of its block: plane-llm
// `pools_block::the_plane_refuses_what_core_refused` ("pool name 'claude' conflicts with model name").

/// GAP (NEEDS 925): plane-llm holds a pool named `admin`, not one named `api`; the llm plane's
/// refusal of its block, read through the path boot and `--validate` take.
#[test]
fn test_validate_rejects_pool_named_api() {
    let errs = valid_doc()
        .pool("api", make_pool(vec![make_member("mymodel")]))
        .plane_refusals()
        .expect_err("a pool named 'api' must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("pool name 'api' is reserved")),
        "expected a reserved-admin-name error for the pool; got: {errs:?}"
    );
}

#[test]
fn test_validate_rejects_provider_named_api() {
    let mut providers = HashMap::new();
    providers.insert(
        "api".to_string(),
        make_provider(proto_a(), "https://api.example.com", "API_KEY"),
    );
    let cfg = make_root_cfg(providers);
    let errs = validate(&cfg).expect_err("a provider named 'api' must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("provider name 'api' is reserved")),
        "expected a reserved-admin-name error for the provider; got: {errs:?}"
    );
}

// A model named `api` (BUSBAR-3103) is the llm plane's refusal of its block: plane-llm
// `pools_block::the_plane_refuses_what_core_refused` ("model name 'api' is reserved").

/// GAP (NEEDS 925): the 1.5.5 sentence. The llm plane prefixes its refusals with its block's name,
/// so the 1.5.5 sentence must appear whole inside the plane's refusal; plane-llm words it
/// differently today (an upgrade text difference to settle, not to drop).
#[test]
fn test_validate_rejects_pool_named_admin_with_legacy_message() {
    let errs = valid_doc()
        .pool("admin", make_pool(vec![make_member("mymodel")]))
        .plane_refusals()
        .expect_err("a pool named 'admin' must fail validation");
    let want = "pool name 'admin' is reserved: 'admin' is a built-in management prefix (the auth middleware routes /admin and /admin/* to the operator admin surface), so a pool reachable via that path is unreachable to clients and bypasses per-pool governance; rename it";
    assert!(
        errs.iter().any(|e| e.contains(want)),
        "expected the exact legacy reserved-name error for the pool; got: {errs:?}"
    );
}

#[test]
fn test_validate_rejects_provider_named_admin_with_legacy_message() {
    let mut providers = HashMap::new();
    providers.insert(
        "admin".to_string(),
        make_provider(proto_a(), "https://api.example.com", "API_KEY"),
    );
    let cfg = make_root_cfg(providers);
    let errs = validate(&cfg).expect_err("a provider named 'admin' must fail validation");
    let want = "BUSBAR-3103: provider name 'admin' is reserved: 'admin' is a built-in management prefix (the auth middleware routes /admin and /admin/* to the operator admin surface), so a provider reachable via the adhoc /admin/<model> route is unreachable to clients; rename it. See https://getbusbar.com/docs/1.6/errors/BUSBAR-3103";
    assert!(
        errs.iter().any(|e| e == want),
        "expected the exact legacy reserved-name error for the provider; got: {errs:?}"
    );
}

/// GAP (NEEDS 925): as the pool case above, for a model named `admin`.
#[test]
fn test_validate_rejects_model_named_admin_with_legacy_message() {
    let errs = valid_doc()
        .model("admin", make_model("myprovider", 10))
        .plane_refusals()
        .expect_err("a model named 'admin' must fail validation");
    let want = "model name 'admin' is reserved: 'admin' is a built-in management prefix (the auth middleware routes /admin and /admin/* to the operator admin surface), so a model reachable via /admin/v1/messages is unreachable to clients and bypasses per-model governance; rename it";
    assert!(
        errs.iter().any(|e| e.contains(want)),
        "expected the exact legacy reserved-name error for the model; got: {errs:?}"
    );
}

#[test]
fn test_validate_allows_api_prefixed_but_boundary_safe_names() {
    let doc = valid_doc().pool("apix", make_pool(vec![make_member("mymodel")]));
    assert!(
        doc.refusals().is_ok(),
        "an 'apix' pool is boundary-safe and must validate"
    );
}

#[test]
fn test_validate_rejects_bad_breaker_params() {
    let cases: Vec<(&str, config::BreakerCfg, &str)> = vec![
        (
            "min_requests 0",
            make_breaker(
                15,
                120,
                Some(make_trip(config::BreakerTripMode::ErrorRate, 30, 0.5, 0, 3)),
            ),
            "trip.min_requests must be >= 1",
        ),
        (
            "window_s 0",
            make_breaker(
                15,
                120,
                Some(make_trip(config::BreakerTripMode::ErrorRate, 0, 0.5, 5, 3)),
            ),
            "trip.window_secs must be >= 1",
        ),
        (
            "threshold > 1.0",
            make_breaker(
                15,
                120,
                Some(make_trip(config::BreakerTripMode::ErrorRate, 30, 1.5, 5, 3)),
            ),
            "trip.threshold must be in (0.0, 1.0]",
        ),
        (
            "threshold 0.0",
            make_breaker(
                15,
                120,
                Some(make_trip(config::BreakerTripMode::ErrorRate, 30, 0.0, 5, 3)),
            ),
            "trip.threshold must be in (0.0, 1.0]",
        ),
        (
            "consecutive n 0",
            make_breaker(
                15,
                120,
                Some(make_trip(
                    config::BreakerTripMode::Consecutive,
                    30,
                    0.5,
                    5,
                    0,
                )),
            ),
            "trip.consecutive_n must be >= 1",
        ),
        (
            "max_cooldown < base_cooldown",
            make_breaker(
                100,
                50,
                Some(make_trip(config::BreakerTripMode::ErrorRate, 30, 0.5, 5, 3)),
            ),
            "max_cooldown_secs",
        ),
        (
            // A zero base cooldown yields a degenerate breaker that re-admits
            // a tripped backend immediately — must fail loud, mirroring the trip.* zero-floor guards.
            "base_cooldown 0",
            make_breaker(
                0,
                120,
                Some(make_trip(config::BreakerTripMode::ErrorRate, 30, 0.5, 5, 3)),
            ),
            "base_cooldown_secs must be >= 1",
        ),
        (
            // The max-cooldown twin of the above.
            "max_cooldown 0",
            make_breaker(
                0,
                0,
                Some(make_trip(config::BreakerTripMode::ErrorRate, 30, 0.5, 5, 3)),
            ),
            "max_cooldown_secs must be >= 1",
        ),
    ];

    for (desc, breaker, expected) in cases {
        let mut pool = make_pool(vec![make_member("mymodel")]);
        pool["breaker"] = serde_json::to_value(&breaker).expect("a breaker writes");
        let doc = valid_doc().pool("mypool", pool);
        let errs = doc
            .refusals()
            .unwrap_err_or_default(format!("breaker case '{desc}' must fail validation"));
        assert!(
            errs.iter().any(|e| e.contains(expected)),
            "case '{desc}': expected error containing '{expected}'; got: {errs:?}"
        );
    }
}

#[test]
fn test_validate_accepts_good_breaker_params() {
    let mut pool = make_pool(vec![make_member("mymodel")]);
    pool["breaker"] = serde_json::to_value(make_breaker(
        15,
        120,
        Some(make_trip(config::BreakerTripMode::ErrorRate, 30, 1.0, 1, 3)),
    ))
    .expect("a breaker writes");
    let doc = valid_doc().pool("mypool", pool);
    assert!(
        doc.refusals().is_ok(),
        "a well-formed breaker config must validate"
    );
}

#[test]
fn test_validate_rejects_zero_cooldown_breaker() {
    for (base, max, expected) in [
        (0u64, 120u64, "base_cooldown_secs must be >= 1"),
        (15, 0, "max_cooldown_secs must be >= 1"),
        (0, 0, "base_cooldown_secs must be >= 1"),
    ] {
        let mut pool = make_pool(vec![make_member("mymodel")]);
        pool["breaker"] =
            serde_json::to_value(make_breaker(base, max, None)).expect("a breaker writes");
        let doc = valid_doc().pool("mypool", pool);
        let errs = doc.refusals().unwrap_err_or_default(format!(
            "breaker base={base} max={max} must fail validation"
        ));
        assert!(
            errs.iter()
                .any(|e| e.contains(expected) && e.contains("mypool")),
            "base={base} max={max}: expected error containing '{expected}'; got: {errs:?}"
        );
    }

    let mut pool = make_pool(vec![make_member("mymodel")]);
    pool["breaker"] = serde_json::to_value(make_breaker(1, 1, None)).expect("a breaker writes");
    let doc = valid_doc().pool("mypool", pool);
    assert!(
        doc.refusals().is_ok(),
        "a breaker with base==max==1 is the minimum well-formed config and must validate"
    );
}

#[test]
fn test_validate_rejects_zero_failover_deadline() {
    let mut pool = make_pool(vec![make_member("mymodel")]);
    pool["failover"] = serde_json::json!({ "timeout_secs": 0, "max_hops": 3 });
    let doc = valid_doc().pool("mypool", pool);
    let errs = doc
        .refusals()
        .expect_err("failover.timeout_secs: 0 must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("failover.timeout_secs must be >= 1") && e.contains("mypool")),
        "expected a zero-failover-deadline error for 'mypool'; got: {errs:?}"
    );
}

#[test]
fn test_validate_accepts_positive_failover_deadline_and_zero_cap() {
    let mut pool = make_pool(vec![make_member("mymodel")]);
    pool["failover"] = serde_json::json!({ "timeout_secs": 30, "max_hops": 0 });
    let doc = valid_doc().pool("mypool", pool);
    assert!(
        doc.refusals().is_ok(),
        "a positive failover.timeout_secs with max_hops:0 must validate"
    );
}

#[test]
fn test_validate_rejects_unknown_failover_exclusion() {
    let mut pool = make_pool(vec![make_member("mymodel")]);
    pool["failover"] =
        serde_json::json!({ "timeout_secs": 30, "exclusions": ["mymodell"], "max_hops": 3 });
    let doc = valid_doc().pool("mypool", pool);
    let errs = doc
        .refusals()
        .expect_err("an unknown failover exclusion must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("failover.exclusions references 'mymodell'")
                && e.contains("not a member of the pool")),
        "expected an unknown-exclusion error naming 'mymodell'; got: {errs:?}"
    );
}

#[test]
fn a_role_binding_grant_of_an_undeclared_kind_is_refused_at_validation() {
    let binding: config::RoleBindingCfg = busbar_contract::yaml::from_str("allowed_widgets: [x]\n")
        .expect("`allowed_{kind}s` is a role-binding key");
    let mut cfg = make_root_cfg(valid_providers());
    let mut auth = config::AuthCfg::default_none();
    auth.chain = vec![config::AuthChainEntry::bare("keys")];
    auth.role_bindings.insert(
        "keys".to_string(),
        std::collections::BTreeMap::from([("ops".to_string(), binding)]),
    );
    cfg.auth = Some(auth);
    let errs = validate(&cfg).expect_err("an undeclared kind must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("role_bindings.keys.ops") && e.contains("allowed_widgets")),
        "expected the undeclared-kind error naming the binding and field; got: {errs:?}"
    );
    for not_a_grant in [
        "grop: x\n",
        "allowed_widgets: x\n",
        "allowed_widgets: [1]\n",
    ] {
        assert!(
            busbar_contract::yaml::from_str::<config::RoleBindingCfg>(not_a_grant).is_err(),
            "`{not_a_grant}` is not a role-binding grant"
        );
    }
}

#[test]
fn test_validate_rejects_bad_chain_and_role_binding_scopes() {
    let mut cfg = make_root_cfg(valid_providers());
    let mut auth = config::AuthCfg::default_none();
    let mut entry = config::AuthChainEntry::bare("keys");
    entry.max_admin_scope = Some("superuser".to_string());
    auth.chain = vec![entry];
    auth.role_bindings.insert(
        "keys".to_string(),
        std::collections::BTreeMap::from([(
            "viewers".to_string(),
            config::RoleBindingCfg {
                group: None,
                admin_scope: Some("readonly".to_string()),
                verbs: None,
                plane_grants: Default::default(),
                caller_credential_sets: Vec::new(),
            },
        )]),
    );
    cfg.auth = Some(auth);
    let errs = validate(&cfg).expect_err("typo'd scope tokens must fail validation");
    assert!(
        errs.iter().any(|e| e.contains("auth chain entry 'keys'")
            && e.contains("unknown max_admin_scope 'superuser'")),
        "expected the chain-entry max_admin_scope error; got: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("role_bindings.keys.viewers")
            && e.contains("unknown admin_scope 'readonly'")),
        "expected the role_bindings admin_scope error; got: {errs:?}"
    );

    assert!(
        errs.iter()
            .filter(|e| e.contains("superuser") || e.contains("readonly"))
            .all(|e| e.contains("read-only") && e.contains("full")),
        "scope errors must enumerate the valid scope tokens (read-only or full); got: {errs:?}"
    );

    assert!(
        errs.iter()
            .filter(|e| e.contains("superuser") || e.contains("readonly"))
            .all(|e| !e.contains("hooks-register") && !e.contains("mint")),
        "scope errors must not mention the retired hooks-register/mint tokens; got: {errs:?}"
    );
}

#[test]
fn a_verb_allow_list_naming_an_unknown_verb_is_refused_at_validation() {
    // The admin verb table the names are judged against is the admin surface's: installed as boot installs it.
    busbar_core_admin::install();
    let errors_for = |yaml: &str| -> Vec<String> {
        let binding: config::RoleBindingCfg =
            busbar_contract::yaml::from_str(yaml).expect("`verbs:` is a role-binding key");
        let mut cfg = make_root_cfg(valid_providers());
        let mut auth = config::AuthCfg::default_none();
        auth.chain = vec![config::AuthChainEntry::bare("keys")];
        auth.role_bindings.insert(
            "keys".to_string(),
            std::collections::BTreeMap::from([("ops".to_string(), binding)]),
        );
        cfg.auth = Some(auth);
        validate(&cfg)
            .err()
            .unwrap_or_default()
            .into_iter()
            .filter(|e| e.contains("role_bindings.keys.ops.verbs"))
            .collect()
    };

    let unknown = errors_for("verbs: [get_keys, not_a_verb]");
    assert_eq!(
        unknown.len(),
        1,
        "exactly the unknown name is refused: {unknown:?}"
    );
    assert!(
        unknown[0].contains("unknown admin verb 'not_a_verb'") && unknown[0].contains("\"*\""),
        "the refusal names the verb and the valid forms: {unknown:?}"
    );
    let shape = errors_for("verbs: full");
    assert!(
        shape.len() == 1 && shape[0].contains("must be \"*\" or a list of admin verb names"),
        "a scalar other than `*` is refused: {shape:?}"
    );
    for valid in ["verbs: \"*\"", "verbs: [get_keys, post_keys]", "verbs: []"] {
        assert_eq!(
            errors_for(valid),
            Vec::<String>::new(),
            "{valid} is a valid allow-list"
        );
    }
}

#[test]
fn validate_admin_scope_mint_now_errors() {
    let mut cfg = make_root_cfg(valid_providers());
    let mut auth = config::AuthCfg::default_none();
    let mut entry = config::AuthChainEntry::bare("keys");
    entry.max_admin_scope = Some("mint".to_string());
    auth.chain = vec![entry];
    auth.role_bindings.insert(
        "keys".to_string(),
        std::collections::BTreeMap::from([(
            "portal".to_string(),
            config::RoleBindingCfg {
                group: None,
                admin_scope: Some("mint".to_string()),
                verbs: None,
                plane_grants: Default::default(),
                caller_credential_sets: Vec::new(),
            },
        )]),
    );
    cfg.auth = Some(auth);
    let errs = validate(&cfg).expect_err("`mint` is no longer a valid scope token");
    assert!(
        errs.iter().any(|e| e.contains("role_bindings.keys.portal")
            && e.contains("unknown admin_scope 'mint'")
            && e.contains("read-only or full")),
        "expected the role_bindings mint error naming the two-rung set; got: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("auth chain entry 'keys'")
            && e.contains("unknown max_admin_scope 'mint'")),
        "expected the chain-entry mint error; got: {errs:?}"
    );
}

#[test]
fn validate_admin_auth_plugin_name_no_longer_rejected() {
    let mut cfg = make_root_cfg(valid_providers());
    cfg.admin_auth = vec![
        busbar_kernel::config::operator_provider().to_string(),
        "example-admin".to_string(),
    ];
    let res = validate(&cfg);
    if let Err(errs) = res {
        assert!(
            !errs
                .iter()
                .any(|e| e.contains("admin_auth names unknown module")),
            "a non-builtin admin module name must not be statically rejected; got: {errs:?}"
        );
    }
}

#[test]
fn test_validate_accepts_known_failover_exclusion() {
    let mut pool = make_pool(vec![make_member("mymodel"), make_member("secondmodel")]);
    pool["failover"] =
        serde_json::json!({ "timeout_secs": 30, "exclusions": ["secondmodel"], "max_hops": 3 });
    let doc = valid_doc()
        .model("secondmodel", make_model("myprovider", 10))
        .pool("mypool", pool);
    assert!(
        doc.refusals().is_ok(),
        "a failover exclusion naming a real pool member must validate"
    );
}

#[test]
fn test_validate_rejects_admin_token_without_module() {
    let mut cfg = make_root_cfg(valid_providers());
    let mut auth = config::AuthCfg::default_none();
    let mut entry = config::AuthChainEntry::bare(config::operator_provider());
    entry.token =
        Some(crate::distribution::config_validation_application::source_fill("BUSBAR_ADMIN_TOKEN"));
    auth.admin_auth = vec![entry];
    cfg.auth = Some(auth.clone());

    validate(&cfg).expect("the distribution includes the configured operator module");
    // No archive is staged: the operator module is linked, so no publisher is trusted (a publisher
    // naming no plugin is a refused trust policy).
    let directory = crate::root::test_plugins::scratch("missing-admin-auth-module");
    let plugins = config::PluginsCfg {
        enabled: true,
        dir: directory.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let registry = busbar_kernel::plugins_preflight(
        None,
        None,
        &Default::default(),
        &Default::default(),
        &plugins,
        &Default::default(),
    )
    .expect("the actual linked plugin registry opens");
    let secrets = config::secret::SecretResolver::builtins_only();
    busbar_kernel::auth::AdminAuthChain::build(&auth, &registry, &secrets)
        .expect("the registered operator module is available");

    let missing = "absent-admin-auth-module";
    let mut entry = config::AuthChainEntry::bare(missing);
    entry.token =
        Some(crate::distribution::config_validation_application::source_fill("BUSBAR_ADMIN_TOKEN"));
    auth.admin_auth = vec![entry];
    let err = busbar_kernel::auth::AdminAuthChain::build(&auth, &registry, &secrets)
        .expect_err("a configured admin token must never hide an absent auth module");
    assert!(
        err.contains(missing) && err.contains("kind: auth") && err.contains("could not be loaded"),
        "the boot refusal names the missing admin auth module: {err}"
    );
}

#[test]
fn test_validate_chain_tokens_module_removed_message() {
    for legacy in ["tokens", "static-tokens"] {
        let mut cfg = make_root_cfg(valid_providers());
        cfg.auth = Some(make_auth_chain(
            &[legacy],
            busbar_kernel::auth::UpstreamCreds::Own,
        ));
        // The semantic pass treats the name as plugin-shaped; the refusal is plugin resolution's.
        validate(&cfg).unwrap_or_else(|errs| {
            panic!("chain module '{legacy}' passes the semantic pass; got: {errs:?}")
        });
        let directory = crate::root::test_plugins::scratch("chain-legacy-module-disabled");
        let disabled = busbar_kernel::config::PluginsCfg {
            enabled: false,
            dir: directory.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let refusal = busbar_kernel::plugins_preflight(
            None,
            cfg.auth.as_ref(),
            &Default::default(),
            &Default::default(),
            &disabled,
            &Default::default(),
        )
        .err()
        .unwrap_or_else(|| panic!("chain module '{legacy}' must be refused with plugins disabled"));
        let _ = std::fs::remove_dir_all(&directory);
        assert!(
            refusal.contains(&format!("auth.chain names plugin module(s) [{legacy}]"))
                && refusal.contains("plugins.enabled"),
            "expected the plugin-resolution refusal naming '{legacy}'; got: {refusal}"
        );
    }
}

#[test]
fn test_validate_chain_unknown_module_rejected_keys_accepted() {
    let mut cfg = make_root_cfg(valid_providers());
    cfg.auth = Some(make_auth_chain(
        &["okta"],
        busbar_kernel::auth::UpstreamCreds::Own,
    ));
    assert!(
        validate(&cfg).is_ok(),
        "a plugin-shaped (non-keys, non-removed-legacy) chain module must NOT be rejected at this \
         pre-registry layer; got: {:?}",
        validate(&cfg)
    );

    let mut cfg = make_root_cfg(valid_providers());
    cfg.auth = Some(make_auth_chain(
        &["tokens"],
        busbar_kernel::auth::UpstreamCreds::Own,
    ));
    // `tokens` is plugin-shaped to the semantic pass; its refusal is plugin resolution's (see
    // `test_validate_chain_tokens_module_removed_message`).
    assert!(
        validate(&cfg).is_ok(),
        "chain module 'tokens' passes the semantic pass; got: {:?}",
        validate(&cfg)
    );

    let mut cfg = make_root_cfg(valid_providers());
    cfg.auth = Some(make_auth_chain(
        &["keys"],
        busbar_kernel::auth::UpstreamCreds::Own,
    ));
    assert!(
        validate(&cfg).is_ok(),
        "auth.chain: [keys] must validate; got: {:?}",
        validate(&cfg)
    );

    let mut cfg = make_root_cfg(valid_providers());
    cfg.auth = Some(make_auth_chain(
        &[],
        busbar_kernel::auth::UpstreamCreds::Own,
    ));
    assert!(
        validate(&cfg).is_ok(),
        "an empty auth chain must validate (open front door)"
    );
}

#[test]
fn test_1_5_2_keys_chain_without_mint_path_is_boot_error() {
    let mut cfg = make_root_cfg(valid_providers());

    let mut auth = busbar_kernel::config::AuthCfg::default_none();
    auth.chain = vec![busbar_kernel::config::AuthChainEntry::bare(
        busbar_kernel::config::KEYS_MODULE,
    )];
    auth.signing_key =
        Some(crate::distribution::config_validation_application::source_fill("BUSBAR_SIGNING_KEY"));
    cfg.auth = Some(auth);
    let errs =
        validate(&cfg).expect_err("keys chain with no usable mint path must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("no admin credential can mint")),
        "expected the mint-path boot error; got: {errs:?}"
    );
}

#[test]
fn test_keys_chain_without_signing_key_is_boot_error() {
    let mut cfg = make_root_cfg(valid_providers());

    let mut auth = busbar_kernel::config::AuthCfg::default_none();
    auth.chain = vec![busbar_kernel::config::AuthChainEntry::bare(
        busbar_kernel::config::KEYS_MODULE,
    )];
    auth.admin_auth = operator_mint_path();
    assert!(
        auth.signing_key.is_none(),
        "the RED case sets no signing_key"
    );
    cfg.auth = Some(auth);
    let errs = validate(&cfg).expect_err("keys chain without a signing_key must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("auth.signing_key is required")),
        "expected the signing-key requirement boot error; got: {errs:?}"
    );

    let mut auth_ok = busbar_kernel::config::AuthCfg::default_none();
    auth_ok.chain = vec![busbar_kernel::config::AuthChainEntry::bare(
        busbar_kernel::config::KEYS_MODULE,
    )];
    auth_ok.admin_auth = operator_mint_path();
    auth_ok.signing_key =
        Some(crate::distribution::config_validation_application::source_fill("BUSBAR_SIGNING_KEY"));
    cfg.auth = Some(auth_ok);
    assert!(
        validate(&cfg).is_ok(),
        "a keys chain WITH signing_key + a usable mint path must validate; got: {:?}",
        validate(&cfg)
    );
}

#[test]
fn test_1_5_2_oidc_chain_needs_no_mint_path() {
    let mut cfg = make_root_cfg(valid_providers());
    cfg.auth = Some(make_auth_chain(
        &["test-idp-double"],
        busbar_kernel::auth::UpstreamCreds::Own,
    ));
    let r = validate(&cfg);
    assert!(
        r.is_ok(),
        "an external-idp (externally-issued) chain must need no mint path; got: {r:?}"
    );
}

#[test]
fn test_1_5_2_keys_chain_external_admin_needs_full_scope_to_mint() {
    let mut cfg = make_root_cfg(valid_providers());

    let mut auth = busbar_kernel::config::AuthCfg::default_none();
    auth.chain = vec![busbar_kernel::config::AuthChainEntry::bare(
        busbar_kernel::config::KEYS_MODULE,
    )];
    auth.signing_key =
        Some(crate::distribution::config_validation_application::source_fill("BUSBAR_SIGNING_KEY"));

    auth.admin_auth = vec![busbar_kernel::config::AuthChainEntry::bare(
        "test-external-idp",
    )];
    cfg.auth = Some(auth);
    let errs = validate(&cfg)
        .expect_err("a keys chain whose only admin module cannot mint must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("no admin credential can mint")),
        "expected the mint-path boot error for the external-idp gap; got: {errs:?}"
    );

    let mut auth_ok = busbar_kernel::config::AuthCfg::default_none();
    auth_ok.chain = vec![busbar_kernel::config::AuthChainEntry::bare(
        busbar_kernel::config::KEYS_MODULE,
    )];
    auth_ok.signing_key =
        Some(crate::distribution::config_validation_application::source_fill("BUSBAR_SIGNING_KEY"));
    let mut admin = busbar_kernel::config::AuthChainEntry::bare("test-external-idp");
    admin.max_admin_scope = Some("full".to_string());
    auth_ok.admin_auth = vec![admin];
    cfg.auth = Some(auth_ok);
    assert!(
        validate(&cfg).is_ok(),
        "an external admin module with max_admin_scope: full is a usable mint path; got: {:?}",
        validate(&cfg)
    );
}

#[test]
fn test_validate_token_on_non_operator_entry_rejected() {
    // Bind the linked operator first: the fixture's default admin chain then resolves, and the
    // misplaced token is the refusal that is read.
    crate::dist_root_install::install();
    crate::root::test_plugins::bind_operator();
    let mut cfg = make_root_cfg(valid_providers());
    let mut auth = config::AuthCfg::default_none();
    let mut entry = config::AuthChainEntry::bare("keys");
    entry.token =
        Some(crate::distribution::config_validation_application::source_fill("MISPLACED_SECRET"));
    auth.chain = vec![entry];
    cfg.auth = Some(auth);
    let errs = validate(&cfg).expect_err("token on a non-operator entry must fail validation");

    let op = config::operator_provider();
    assert!(
        errs.iter().any(|e| *e
            == format!(
                "BUSBAR-3115: auth chain entry 'keys' sets `token:`, which belongs to the \
                 built-in `{op}` module only; move it, e.g. See \
                 https://getbusbar.com/docs/1.6/errors/BUSBAR-3115\n\n    admin_auth:\n      - \
                 {op}: {{ token: {{ env: BUSBAR_OPERATOR_TOKEN }} }}\n"
            )),
        "expected the misplaced-token error with its relocation hint; got: {errs:?}"
    );
}

#[test]
fn test_validate_passthrough_warns_on_nonempty_configured_key() {
    use tracing_subscriber::layer::SubscriberExt as _;

    let leak_env = "BUSBAR_T_R22_PASSTHROUGH_LEAK_KEY";
    let vendor_b_env = "BUSBAR_T_R22_PASSTHROUGH_VENDOR_B_KEY";
    std::env::set_var(leak_env, "sk-busbar-secret-should-not-leak");
    std::env::remove_var(vendor_b_env);

    let mut providers = HashMap::new();
    providers.insert(
        "leaky".to_string(),
        make_provider(proto_a(), "https://api.example.com", leak_env),
    );
    providers.insert(
        "vendor-b".to_string(),
        make_provider(
            shipped_protocol(3),
            "https://vendor-b.example.com",
            vendor_b_env,
        ),
    );
    let mut cfg = passthrough_cfg(providers);
    cfg.auth = Some(make_auth_chain(
        &[],
        busbar_kernel::auth::UpstreamCreds::Passthrough,
    ));

    let cap = WarnCapture::default();
    let subscriber = tracing_subscriber::registry().with(cap.clone());
    let result = tracing::subscriber::with_default(subscriber, || validate(&cfg));

    std::env::remove_var(leak_env);

    assert!(
        result.is_ok(),
        "passthrough + non-empty key is a warning, not a hard error; got: {result:?}"
    );

    let msgs = cap.messages();
    assert!(
        msgs.iter()
            .any(|m| m.contains("inert dead config") && m.contains("leaky")),
        "expected a passthrough inert-configured-key warning naming the 'leaky' provider; got: {msgs:?}"
    );

    assert!(
        !msgs.iter().any(|m| m.contains("vendor-b")),
        "a provider whose api_key_env resolves empty must NOT warn (legit signature-auth passthrough); got: {msgs:?}"
    );
}

/// `providers` served under the llm plane's all-pools `upstream_credentials: passthrough` (ROOT-TERM-CUT:
/// the default is a word of the plane's block, and each member the catalog serves carries it): one
/// model per provider in the block, read and resolved as boot reads it, then given `providers` as
/// configured (each provider's own api_key reference). The linked plane is given a caller carrier for its protocol
/// (`x-api-key`): a passthrough member needs one its protocol declares (BYOK-MODEL rule 1, BUSBAR-3413), which the
/// shipped plane states only with the interface move (row 15); the property under test is the inert-key warning.
fn passthrough_cfg(providers: HashMap<String, config::ProviderCfg>) -> RootCfg {
    let mut names: Vec<&String> = providers.keys().collect();
    names.sort();
    let mut doc = Doc::new().block("upstream_credentials", serde_json::json!("passthrough"));
    for name in names {
        doc = doc
            .provider(name, proto_a(), "https://api.example.com")
            .model(&format!("{name}-model"), make_model(name, 10));
    }
    let mut planes = linked_provider_planes();
    for plane in &mut planes {
        if plane.protocols.contains(proto_a()) {
            plane
                .caller_carriers
                .push(busbar_ports::plane::ProtocolCallerCarrier {
                    protocol: proto_a().into(),
                    carrier: busbar_ports::auth::DeclaredCarrier {
                        place: busbar_ports::auth::CarrierPlace::Header,
                        field: "x-api-key".into(),
                        scheme: None,
                        proof: false,
                    },
                });
        }
    }
    let deploy = boot_read(doc.document()).unwrap_or_else(|errors| panic!("{errors:?}"));
    let mut cfg = config::resolve_with_provider_planes(&deploy, &doc.defs, &planes)
        .unwrap_or_else(|errors| panic!("the fixture document resolves: {errors:?}"))
        .config;
    cfg.providers = make_root_cfg(providers).providers;
    cfg
}

#[test]
fn test_validate_passthrough_no_warn_when_all_keys_empty() {
    use tracing_subscriber::layer::SubscriberExt as _;

    let empty_env = "BUSBAR_T_R22_PASSTHROUGH_EMPTY_KEY";
    std::env::remove_var(empty_env);

    let mut providers = HashMap::new();
    providers.insert(
        "p".to_string(),
        make_provider(proto_a(), "https://api.example.com", empty_env),
    );
    let mut cfg = passthrough_cfg(providers);
    cfg.auth = Some(make_auth_chain(
        &[],
        busbar_kernel::auth::UpstreamCreds::Passthrough,
    ));

    let cap = WarnCapture::default();
    let subscriber = tracing_subscriber::registry().with(cap.clone());
    let result = tracing::subscriber::with_default(subscriber, || validate(&cfg));

    assert!(result.is_ok(), "passthrough with empty keys must validate");
    let msgs = cap.messages();
    assert!(
        !msgs.iter().any(|m| m.contains("inert dead config")),
        "no inert-configured-key warning may fire when every api_key_env resolves empty — the guard \
         keys off the RESOLVED value, not the presence of passthrough mode; got: {msgs:?}"
    );
}

#[test]
fn test_validate_empty_chain_carries_no_requirement() {
    let mut cfg = make_root_cfg(valid_providers());
    cfg.auth = Some(make_auth_chain(
        &[],
        busbar_kernel::auth::UpstreamCreds::Own,
    ));
    assert!(
        validate(&cfg).is_ok(),
        "an empty auth chain carries no token requirement"
    );
}

#[test]
fn test_reject_cidr_metadata_entries() {
    let mut providers = HashMap::new();
    providers.insert(
        "p".to_string(),
        make_provider(proto_b(), "https://api.vendor-a.example.com", "API_KEY"),
    );
    let cfg = make_root_cfg_with_blocked(providers, vec!["169.254.0.0/16".to_string()]);
    let errs =
        validate(&cfg).expect_err("a CIDR blocked_metadata_hosts entry must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("security.blocked_metadata_hosts")
                && e.contains("169.254.0.0/16")
                && e.contains("CIDR")),
        "expected a CIDR rejection naming the key+value; got: {errs:?}"
    );

    let mut providers = HashMap::new();
    providers.insert(
        "p".to_string(),
        make_provider(proto_b(), "https://api.vendor-a.example.com", "API_KEY"),
    );
    let mut cfg = make_root_cfg(providers);
    cfg.allow_metadata_hosts = vec!["\x310.0.0.0/8".to_string()];
    let errs = validate(&cfg).expect_err("the retired allow_metadata_hosts must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.starts_with("security.allow_metadata_hosts is retired (BUSBAR-3136)")),
        "expected the retired-key refusal naming security.allow_metadata_hosts; got: {errs:?}"
    );

    let mut providers = HashMap::new();
    providers.insert(
        "prov".to_string(),
        make_provider_allow_hosts("https://api.vendor-a.example.com", &["169.254.169.254/32"]),
    );
    let cfg = make_root_cfg(providers);
    let errs = validate(&cfg)
        .expect_err("the retired per-provider allow_metadata_hosts must fail validation");
    assert!(
        errs.iter().any(|e| e
            .starts_with("provider 'prov' allow_metadata_hosts is retired (BUSBAR-3136)")),
        "expected the retired-key refusal naming the provider's allow_metadata_hosts; got: {errs:?}"
    );

    let mut providers = HashMap::new();
    providers.insert(
        "p".to_string(),
        make_provider(proto_b(), "https://api.vendor-a.example.com", "API_KEY"),
    );
    let mut cfg = make_root_cfg(providers);
    cfg.blocked_metadata_hosts = vec![
        "169.254.169.254".to_string(),
        "metadata.example.com".to_string(),
    ];
    if let Err(errs) = validate(&cfg) {
        assert!(
            !errs.iter().any(|e| e.contains("CIDR")),
            "exact IP/hostname entries must not trip the CIDR guard; got: {errs:?}"
        );
    }
}

const NO_HOST_ENTRIES: [&str; 10] = [
    "b\u{fc}cher\u{ff1c}.example",
    "%6c%6fcalhost",
    "169%2e254%2e169%2e254",
    "1.2.3.4.5",
    "999.1.1.1",
    "foo.127",
    "x.0",
    "db.1",
    "0x",
    "\u{ff11}.\u{ff12}.\u{ff13}.\u{ff14}.\u{ff15}",
];

fn no_host_entries_baseline() -> RootCfg {
    let mut cfg = make_root_cfg(valid_providers());
    cfg.auth = Some(make_auth_chain(
        &[],
        busbar_kernel::auth::UpstreamCreds::Own,
    ));
    cfg
}

#[test]
fn test_a_metadata_entry_naming_no_host_refuses_startup_naming_the_entry() {
    let entries: Vec<String> = NO_HOST_ENTRIES.iter().map(|e| e.to_string()).collect();
    let mut cfg = no_host_entries_baseline();
    cfg.blocked_metadata_hosts = entries.clone();

    let errs = validate(&cfg).expect_err("an entry naming no usable host refuses startup");
    for key in ["security.blocked_metadata_hosts"] {
        for entry in NO_HOST_ENTRIES {
            let head = format!("BUSBAR-3122: {key} entry '{entry}' names no usable host: ");
            let lines: Vec<&String> = errs.iter().filter(|e| e.starts_with(&head)).collect();
            assert_eq!(lines.len(), 1, "one error for `{entry}` in {key}: {errs:?}");
            assert!(
                lines[0].contains("so it could never match a destination. "),
                "the error says why the entry is refused: {}",
                lines[0]
            );
        }
    }
    assert_eq!(
        errs.iter()
            .filter(|e| e.contains("names no usable host"))
            .count(),
        NO_HOST_ENTRIES.len(),
        "exactly one error per entry: {errs:?}"
    );

    for said in [
        "security.blocked_metadata_hosts entry 'db.1' names no usable host: its last label reads \
         as a number but it is no IPv4 address a URL client reads, so it could never match a \
         destination. Write an address as a dotted quad, or a name whose last label is not a \
         number, or remove it",
        "security.blocked_metadata_hosts entry '%6c%6fcalhost' names no usable host: it holds a \
         '%' escape outside an IPv6 zone id, which a URL client decodes before it dials, so it \
         could never match a destination. Write the host decoded (the name or address it spells), \
         or remove it",
        "security.blocked_metadata_hosts entry 'b\u{fc}cher\u{ff1c}.example' names no usable \
         host: UTS #46 refuses it, so it is no name a URL client would dial, so it could never \
         match a destination. Write the host in ASCII (an internationalized name as its punycode \
         'xn--' form), or remove it",
    ] {
        let said: String =
            busbar_kernel::diagnostics::coded::config_metadata_host_entry_invalid(said).into();
        assert!(errs.iter().any(|e| e == &said), "{said}: {errs:?}");
    }

    let mut cfg = no_host_entries_baseline();
    cfg.blocked_metadata_hosts = vec![
        "\u{ff11}\u{ff10}.\u{ff19}\u{ff19}.\u{ff19}\u{ff19}.\u{ff19}\u{ff19}".to_string(),
        "169.254.169.254".to_string(),
        "2852039166".to_string(),
        "0177.0.0.1".to_string(),
        "fd00:ec2::254".to_string(),
        "fe80::1%eth0".to_string(),
        "metadata.google.internal.".to_string(),
        "\u{ff4d}\u{ff45}\u{ff54}\u{ff41}.example".to_string(),
        "metadata.example.com".to_string(),
    ];
    let result = validate(&cfg);
    assert!(result.is_ok(), "mappable entries boot; got: {result:?}");
}

#[test]
fn test_a_dropped_metadata_entry_lifts_no_real_target() {
    let entries: Vec<String> = NO_HOST_ENTRIES.iter().map(|e| e.to_string()).collect();
    for target in [
        "https://169.254.169.254/latest/meta-data/",
        "https://169.254.170.2/v2/credentials",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://\x3100.100.100.200/latest/meta-data/",
    ] {
        assert!(
            ssrf_blocked_host(target, &entries, false, &entries).is_some(),
            "a dropped allow entry must lift nothing: `{target}` stays blocked"
        );
    }
    let mut cfg = no_host_entries_baseline();
    cfg.blocked_metadata_hosts = entries.clone();
    let provider = cfg
        .providers
        .get_mut("myprovider")
        .expect("valid_providers names `myprovider`");
    provider.base_url = "https://169.254.169.254/".into();
    let errs = validate(&cfg).expect_err("the IMDS address stays refused");
    assert!(
        errs.iter()
            .any(|e| e.contains("targets a blocked cloud-metadata host")),
        "the metadata check still refuses the IMDS base_url: {errs:?}"
    );
    assert!(
        errs.iter().any(|e| e.contains("names no usable host")),
        "an entry naming no usable host is refused too: {errs:?}"
    );
}

#[test]
fn test_metadata_list_entries_and_destinations_meet_at_the_canonical_ascii_host() {
    let fullwidth = "\u{ff11}\u{ff10}.\u{ff19}\u{ff19}.\u{ff19}\u{ff19}.\u{ff19}\u{ff19}";
    for (entry, destination) in [
        (
            "Metadata.MyCloud.Example.",
            "https://metadata.mycloud.example/",
        ),
        (
            "metadata.mycloud.example",
            "https://METADATA.MyCloud.Example./x",
        ),
        ("b\u{fc}cher.example", "https://xn--bcher-kva.example/"),
        ("xn--bcher-kva.example", "https://B\u{dc}CHER.Example/"),
        (fullwidth, "https://10.99.99.99/"),
        (
            "10.99.99.99",
            "https://\u{ff11}\u{ff10}.\u{ff19}\u{ff19}.\u{ff19}\u{ff19}.\u{ff19}\u{ff19}/",
        ),
    ] {
        assert!(
            ssrf_blocked_host(destination, &[], false, &[entry.to_string()]).is_some(),
            "entry `{entry}` and destination `{destination}` name one canonical ASCII host"
        );
    }
    assert!(
        ssrf_blocked_host(
            "https://other.example/",
            &[],
            false,
            &[
                "Metadata.MyCloud.Example.".to_string(),
                fullwidth.to_string()
            ]
        )
        .is_none(),
        "an entry matches only the host it spells"
    );
}

#[test]
fn test_a_cidr_metadata_entry_is_refused_with_the_1_5_5_text() {
    let mut cfg = no_host_entries_baseline();
    cfg.blocked_metadata_hosts = vec!["169.254.0.0/16".to_string()];
    let errs = validate(&cfg).expect_err("a CIDR entry is refused at boot, as on 1.5.5");
    {
        let (key, entry) = ("security.blocked_metadata_hosts", "169.254.0.0/16");
        let said = format!(
            "{key} entry '{entry}' contains '/' (CIDR is not supported here): these lists are matched by EXACT IP or hostname, so a CIDR/slash entry silently never matches and is a no-op. List exact IPs/hostnames instead (e.g. '169.254.169.254', not '169.254.0.0/16')"
        );
        let said: String =
            busbar_kernel::diagnostics::coded::config_metadata_host_entry_invalid(said).into();
        assert!(errs.iter().any(|e| e == &said), "{said}: {errs:?}");
    }
    assert!(
        !errs.iter().any(|e| e.contains("names no usable host")),
        "a CIDR entry gets only its 1.5.5 refusal: {errs:?}"
    );
}

/// BUSBAR-3136: the retired 1.5.5 carve-outs (`security.allow_metadata_hosts`,
/// `security.allow_all_metadata: true`, a provider's `allow_metadata_hosts`) refuse startup, and a
/// metadata or operator-blocked base_url stays refused: nothing lifts the denylist.
#[test]
fn test_the_retired_metadata_carve_outs_refuse_startup_and_lift_nothing() {
    let mut providers = HashMap::new();
    providers.insert(
        "p".to_string(),
        make_provider_allow_hosts("https://\x310.77.77.77/", &["\x310.77.77.77"]),
    );
    let mut cfg = make_root_cfg_with_blocked(providers, vec!["\x310.77.77.77".to_string()]);
    cfg.allow_metadata_hosts = vec!["\x310.77.77.77".to_string()];
    cfg.allow_all_metadata = true;
    let errs = validate(&cfg).expect_err("the retired carve-outs refuse startup");
    for key in [
        "security.allow_metadata_hosts",
        "security.allow_all_metadata",
        "provider 'p' allow_metadata_hosts",
    ] {
        assert!(
            errs.iter().any(
                |e| e.starts_with(&format!("{key} is retired (BUSBAR-3136): "))
                    && e.contains("no configuration admits it")
            ),
            "{key}: {errs:?}"
        );
    }
    assert!(
        errs.iter()
            .any(|e| e.contains("targets a blocked cloud-metadata host '\x310.77.77.77'")),
        "the blocked base_url stays refused: {errs:?}"
    );
    let mut providers = HashMap::new();
    providers.insert(
        "p".to_string(),
        make_provider(proto_b(), "https://\x310.77.77.77/", "API_KEY"),
    );
    let mut cfg = make_root_cfg_with_blocked(providers, Vec::new());
    cfg.allow_metadata_hosts = Vec::new();
    cfg.allow_all_metadata = false;
    assert!(
        validate(&cfg).is_ok(),
        "an empty list and `false` carve nothing and load: {:?}",
        validate(&cfg)
    );
}

#[test]
fn test_ssrf_blocks_backslash_authority_bypass() {
    for blocked in [
        "https://169.254.169.254\\a.b",
        "https://169.254.169.254\\x.allowed.com/v1/messages",
        "https://\x3100.100.100.200\\evil.example.com/",
        "https://metadata.google.internal\\x.allowed.com",
        "https://169.254.169.254\\@allowed.com/path",
    ] {
        assert!(
            ssrf_blocked_host(blocked, &[], false, &[]).is_some(),
            "expected '{blocked}' to be flagged: the backslash terminates the authority \
                 (reqwest rewrites \\ to /), so the real host is the metadata target before it"
        );
    }

    let mut providers = HashMap::new();
    providers.insert(
        "p".to_string(),
        make_provider(
            proto_a(),
            "https://169.254.169.254\\x.allowed.com",
            "API_KEY",
        ),
    );
    let cfg = make_root_cfg(providers);
    let errs = validate(&cfg).expect_err("backslash-authority base_url must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("blocked cloud-metadata host") && e.contains("169.254.169.254")),
        "expected a metadata-host error naming the real metadata host; got: {errs:?}"
    );
}

#[test]
fn test_ssrf_blocks_embedded_tab_newline_bypass() {
    for blocked in [
        "https://169.254.169\t.254/v1/messages",
        "https://169.254.169.254\t/v1/messages",
        "https://169.254\n.169.254/v1/messages",
        "https://169.254.169\r.254/v1/messages",
    ] {
        assert!(
            ssrf_blocked_host(blocked, &[], false, &[]).is_some(),
            "expected '{blocked}' to be flagged: stripping the embedded tab/newline/CR (as \
                 the WHATWG parser and reqwest's `url` crate do) reveals the real metadata host"
        );
    }

    let mut providers = HashMap::new();
    providers.insert(
        "p".to_string(),
        make_provider(proto_a(), "https://169.254.169\t.254", "API_KEY"),
    );
    let cfg = make_root_cfg(providers);
    let errs = validate(&cfg).expect_err("embedded-tab base_url must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("blocked cloud-metadata host") && e.contains("169.254.169.254")),
        "expected a metadata-host error naming the real metadata host; got: {errs:?}"
    );
}

#[test]
fn test_validate_rejects_path_override_host_fusion() {
    let mut providers = HashMap::new();
    let mut fused = make_provider(proto_b(), "https://api.example.com", "API_KEY");
    fused.path = Some(".evil.com/v1/chat/completions".to_string());
    providers.insert("fused".to_string(), fused);
    let cfg = make_root_cfg(providers);
    let errs = validate(&cfg).expect_err("a host-fusing path override must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("fused") && e.contains("must begin with '/'")),
        "expected a leading-slash path error for 'fused'; got: {errs:?}"
    );

    let mut providers2 = HashMap::new();
    let mut imds = make_provider(proto_b(), "https://api.example.com", "API_KEY");
    imds.path = Some("@169.254.169.254/latest/meta-data".to_string());
    providers2.insert("imds".to_string(), imds);
    let cfg2 = make_root_cfg(providers2);
    let errs2 = validate(&cfg2).expect_err("a userinfo-flip path override must fail validation");
    assert!(
        errs2
            .iter()
            .any(|e| e.contains("imds") && e.contains("must begin with '/'")),
        "expected a leading-slash path error for the userinfo-flip override; got: {errs2:?}"
    );
}

#[test]
fn test_validate_accepts_well_formed_path_override() {
    let mut providers = HashMap::new();
    let mut p = make_provider(proto_b(), "https://api.example.com/api/paas/v4", "API_KEY");
    p.path = Some("/chat/completions".to_string());
    providers.insert("ok".to_string(), p);
    let cfg = make_root_cfg(providers);
    assert!(
        validate(&cfg).is_ok(),
        "a leading-slash path override on a public host must validate"
    );
}

#[test]
fn test_validate_rejects_zero_weight_member() {
    let mut zero = make_member("mymodel");
    zero["weight"] = serde_json::json!(0);
    let errs = valid_doc()
        .pool("mypool", make_pool(vec![zero]))
        .refusals()
        .expect_err("a weight:0 pool member must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("weight must be >= 1") && e.contains("mymodel")),
        "expected a weight:0 rejection for 'mymodel'; got: {errs:?}"
    );
}

/// GAP (NEEDS 925): the llm plane refuses an empty member list (BUSBAR-3105) in other words than
/// 1.6-dev core did and no plane-llm case holds it; this case holds the refusal on the path boot
/// and `--validate` take.
#[test]
fn test_validate_rejects_empty_pool_members() {
    let errs = valid_doc()
        .pool("emptypool", make_pool(vec![]))
        .refusals()
        .expect_err("an empty-members pool must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("emptypool") && e.contains("no members")),
        "expected a no-members rejection for 'emptypool'; got: {errs:?}"
    );
}

#[test]
fn test_validate_accepts_pool_with_at_least_one_member() {
    let result = valid_doc().refusals();
    if let Err(errs) = &result {
        assert!(
            !errs.iter().any(|e| e.contains("no members")),
            "a pool with a member must not trip the empty-members guard; got: {errs:?}"
        );
    }
}

#[test]
fn test_validate_accepts_positive_weight_member() {
    let mut w = make_member("mymodel");
    w["weight"] = serde_json::json!(5);
    let doc = valid_doc().pool("mypool", make_pool(vec![w]));
    assert!(
        doc.refusals().is_ok(),
        "a positive-weight pool member must validate"
    );
}

#[test]
fn test_validate_rejects_https_internal_base_url() {
    let mut providers = HashMap::new();
    providers.insert(
        "p".to_string(),
        make_provider(proto_a(), "https://169.254.169.254/", "API_KEY"),
    );
    let cfg = make_root_cfg(providers);
    let errs = validate(&cfg).expect_err("https IMDS base_url must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("blocked cloud-metadata host") && e.contains("169.254.169.254")),
        "expected an SSRF/metadata-host error; got: {errs:?}"
    );
}

/// A pool of the block whose `on_exhausted` falls back to `target`.
fn falling_back_to(target: &str) -> serde_json::Value {
    let mut pool = make_pool(vec![make_member("mymodel")]);
    pool["on_exhausted"] = serde_json::json!({ "fallback_set": target });
    pool
}

/// A pool of the block whose `on_exhausted` queues up to `max_ms`.
fn queueing(max_ms: u64) -> serde_json::Value {
    let mut pool = make_pool(vec![make_member("mymodel")]);
    pool["on_exhausted"] = serde_json::json!({ "queue": { "max_ms": max_ms } });
    pool
}

#[test]
fn test_validate_rejects_unknown_fallback_pool() {
    let errs = valid_doc()
        .pool("mypool", falling_back_to("does_not_exist"))
        .refusals()
        .expect_err("on_exhausted referencing an unknown pool must fail");
    assert!(
        errs.iter().any(
            |e| e.contains("on_exhausted references unknown fallback pool")
                && e.contains("does_not_exist")
        ),
        "expected a dangling-fallback-pool error; got: {errs:?}"
    );
}

#[test]
fn test_validate_accepts_existing_fallback_pool() {
    let doc = valid_doc()
        .pool("mypool", falling_back_to("backup"))
        .pool("backup", make_pool(vec![make_member("mymodel")]));
    assert!(
        doc.refusals().is_ok(),
        "on_exhausted referencing an existing pool must validate"
    );
}

#[test]
fn test_validate_accepts_queue_within_budget() {
    let doc = valid_doc().pool("mypool", queueing(250));
    assert!(
        doc.refusals().is_ok(),
        "a queue max_ms within the failover budget must validate"
    );
}

#[test]
fn test_validate_rejects_queue_max_ms_zero() {
    let errs = valid_doc()
        .pool("mypool", queueing(0))
        .refusals()
        .expect_err("a 0 max_ms queue must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("queue.max_ms must be > 0") && e.contains("mypool")),
        "expected a max_ms>0 error; got: {errs:?}"
    );
}

#[test]
fn test_validate_rejects_queue_max_ms_exceeding_resolved_budget() {
    let mut pool = queueing(2000);
    pool["failover"] = serde_json::json!({ "timeout_secs": 1, "max_hops": 3 });
    let errs = valid_doc()
        .pool("mypool", pool)
        .refusals()
        .expect_err("a max_ms above the resolved failover budget must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("exceeds the resolved failover budget") && e.contains("mypool")),
        "expected a budget-exceeded error resolved against the pool's own 1s timeout; got: {errs:?}"
    );
}

#[test]
fn test_validate_accepts_queue_max_ms_equal_to_resolved_budget() {
    let mut pool = queueing(1000);
    pool["failover"] = serde_json::json!({ "timeout_secs": 1, "max_hops": 3 });
    let doc = valid_doc().pool("mypool", pool);
    assert!(
        doc.refusals().is_ok(),
        "max_ms EXACTLY equal to the resolved failover budget must be accepted (only > is rejected)"
    );
}

#[test]
fn test_validate_rejects_failover_timeout_secs_over_max() {
    let mut pool = make_pool(vec![make_member("mymodel")]);
    pool["failover"] = serde_json::json!({
        "timeout_secs": config::MAX_FAILOVER_DEADLINE_SECS + 1,
        "max_hops": 3,
    });
    let errs = valid_doc()
        .pool("mypool", pool)
        .refusals()
        .expect_err("a failover.timeout_secs above the 24h maximum must be rejected");
    assert!(
        errs.iter()
            .any(|e| e.contains("exceeds the maximum") && e.contains("mypool")),
        "expected a timeout_secs-too-large error; got: {errs:?}"
    );
}

#[test]
fn test_validate_rejects_self_referential_fallback_pool() {
    let errs = valid_doc()
        .pool("mypool", falling_back_to("mypool"))
        .refusals()
        .expect_err("a self-referential fallback pool must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("references itself as its fallback pool") && e.contains("mypool")),
        "expected a self-referential fallback-pool error; got: {errs:?}"
    );

    assert!(
        !errs
            .iter()
            .any(|e| e.contains("references unknown fallback pool")),
        "a self-reference must not be reported as an unknown fallback pool; got: {errs:?}"
    );

    assert!(
        !errs
            .iter()
            .any(|e| e.contains("fallback_set cycle detected")),
        "a self-loop must be reported once by Rule 7, not again by Rule 7b's cycle detector; got: {errs:?}"
    );
}

#[test]
fn test_validate_rejects_two_pool_fallback_cycle() {
    let errs = valid_doc()
        .pool("pool_a", falling_back_to("pool_b"))
        .pool("pool_b", falling_back_to("pool_a"))
        .refusals()
        .expect_err("an A<->B fallback cycle must fail validation");
    let cycle_errs: Vec<&String> = errs
        .iter()
        .filter(|e| e.contains("fallback_set cycle detected"))
        .collect();
    assert_eq!(
        cycle_errs.len(),
        1,
        "an A<->B cycle must be reported exactly once; got: {errs:?}"
    );
    assert!(
        cycle_errs[0].contains("pool_a") && cycle_errs[0].contains("pool_b"),
        "the cycle diagnostic must name both ring members; got: {}",
        cycle_errs[0]
    );
}

#[test]
fn test_validate_rejects_three_pool_fallback_cycle() {
    let mut doc = valid_doc();
    for (name, next) in [("p1", "p2"), ("p2", "p3"), ("p3", "p1")] {
        doc = doc.pool(name, falling_back_to(next));
    }
    let errs = doc
        .refusals()
        .expect_err("a 3-pool fallback cycle must fail validation");
    let cycle_errs: Vec<&String> = errs
        .iter()
        .filter(|e| e.contains("fallback_set cycle detected"))
        .collect();
    assert_eq!(
        cycle_errs.len(),
        1,
        "a 3-pool cycle must be reported exactly once; got: {errs:?}"
    );
}

#[test]
fn test_validate_accepts_acyclic_fallback_chain() {
    let doc = valid_doc()
        .pool("chain_a", falling_back_to("chain_b"))
        .pool("chain_b", falling_back_to("chain_c"))
        .pool("chain_c", make_pool(vec![make_member("mymodel")]));
    assert!(
        doc.refusals().is_ok(),
        "an acyclic A->B->C fallback chain must validate; got: {:?}",
        doc.refusals()
    );
}

#[test]
fn test_validate_accepts_diamond_fallback_no_cycle() {
    let doc = valid_doc()
        .pool("dia_a", falling_back_to("dia_c"))
        .pool("dia_b", falling_back_to("dia_c"))
        .pool("dia_c", make_pool(vec![make_member("mymodel")]));
    assert!(
        doc.refusals().is_ok(),
        "a converging (diamond) fallback graph must validate; got: {:?}",
        doc.refusals()
    );
}

#[test]
fn test_validate_accepts_session_affinity_mode() {
    let mut pool = make_pool(vec![make_member("mymodel")]);
    pool["affinity"] = serde_json::json!({ "mode": "session", "header_name": "x-session-id" });
    let doc = valid_doc().pool("mypool", pool);
    assert!(
        doc.refusals().is_ok(),
        "the supported 'session' affinity mode must validate"
    );
}

#[test]
fn test_validate_accepts_uppercase_url_scheme() {
    let mut providers = valid_providers();

    if let Some((_, p)) = providers.iter_mut().next() {
        p.base_url = "HTTPS://api.example.com".to_string();
    }
    let cfg = make_root_cfg(providers);
    assert!(
        validate(&cfg).is_ok(),
        "an uppercase HTTPS:// scheme is RFC-valid and must not be rejected: {:?}",
        validate(&cfg)
    );

    assert!(scheme_is("HTTPS://h", "https"));
    assert!(scheme_is("Http://h", "http"));
    assert!(!scheme_is("httpsx://h", "https"));
}

#[test]
fn endpoint_userinfo_is_refused_without_echoing_credentials() {
    const PLANTED: &str = "svcuser:hunter2-P4ss@";
    let with_base = |base_url: String, path: Option<&str>, path_base: Option<&str>| {
        let mut providers = valid_providers();
        let p = providers.get_mut("myprovider").expect("the provider");
        p.base_url = base_url;
        p.path = path.map(str::to_string);
        p.path_base = path_base.map(str::to_string);
        validate(&make_root_cfg(providers))
    };

    let accepted = with_base(format!("https://{PLANTED}api.example.com"), None, None);
    assert!(
        accepted.is_err(),
        "transport parsers do not accept endpoint userinfo: {accepted:?}"
    );

    let secure = format!("https://{PLANTED}api.example.com");

    let plaintext = secure.replacen("s://", "://", 1);
    let planted = [
        (
            format!("ftp://{PLANTED}api.example.com"),
            None,
            None,
            "api.example.com",
        ),
        (plaintext, None, None, "api.example.com"),
        (
            format!("https://{PLANTED}169.254.169.254"),
            Some("/v1"),
            Some("/v1beta"),
            "169.254.169.254",
        ),
    ];
    for (base_url, path, path_base, host) in planted {
        let errors = with_base(base_url, path, path_base).expect_err("the planted base is refused");
        let about: Vec<&String> = errors.iter().filter(|e| e.contains("base_url")).collect();
        assert!(
            !about.is_empty(),
            "a base_url refusal was written: {errors:?}"
        );
        for e in &errors {
            assert!(
                !e.contains("hunter2") && !e.contains("svcuser"),
                "a validation error repeated the planted spelling: {e}"
            );
        }
        assert!(
            about
                .iter()
                .all(|e| e.contains(host) || e.contains("userinfo")),
            "each refusal still names the host it is about: {about:?}"
        );
    }

    let with_token_url = |token_url: String| {
        let mut providers = HashMap::new();
        let mut p = make_provider(proto_b(), "https://api.example.com", "API_KEY");
        p.token_url = Some(token_url);
        p.scope = Some("api://x/.default".into());

        p.auth = Some(
            busbar_contract::yaml::from_str(include_str!("../../../../busbar-kernel/src/config_validate/tests/fixtures/client_credentials_style.yaml"))
                .expect("a provider style"),
        );
        providers.insert("myprovider".to_string(), p);
        validate(&make_root_cfg(providers))
    };
    let accepted = with_token_url(format!("https://{PLANTED}login.example.com/token"));
    assert!(
        accepted.is_err(),
        "the auth owner rejects endpoint userinfo before credential resolution: {accepted:?}"
    );
    let plaintext = format!("https://{PLANTED}login.example.com/token").replacen("s://", "://", 1);
    for (token_url, host) in [
        (
            format!("ftp://{PLANTED}login.example.com/token"),
            "login.example.com",
        ),
        (plaintext, "login.example.com"),
        (
            format!("https://{PLANTED}169.254.169.254/token"),
            "169.254.169.254",
        ),
    ] {
        let errors = with_token_url(token_url).expect_err("the planted endpoint is refused");
        let about: Vec<&String> = errors.iter().filter(|e| e.contains("token_url")).collect();
        assert!(
            !about.is_empty(),
            "a token_url refusal was written: {errors:?}"
        );
        for e in &errors {
            assert!(
                !e.contains("hunter2") && !e.contains("svcuser"),
                "a validation error repeated the planted spelling: {e}"
            );
        }
        assert!(
            about
                .iter()
                .all(|e| e.contains(host) || e.contains("userinfo")),
            "each refusal still names the host it is about: {about:?}"
        );
    }
}

#[test]
fn test_validate_rejects_empty_affinity_header_name() {
    let mut pool = make_pool(vec![make_member("mymodel")]);
    pool["affinity"] = serde_json::json!({ "mode": "session", "header_name": "" });
    let err = valid_doc()
        .pool("mypool", pool)
        .refusals()
        .expect_err("empty header_name must be rejected");
    assert!(
        err.iter().any(|e| e.contains("must not be empty")),
        "the error must name the empty-header-name problem: {err:?}"
    );
}

#[test]
fn test_validate_affinity_header_names_follow_the_http_token_grammar() {
    for (name, accepted) in [
        ("X-Session_1", true),
        ("!#$%&'*+-.^_`|~", true),
        ("X Session", false),
        ("X:Session", false),
        ("X\tSession", false),
        ("X\r\nSession", false),
        ("X\0Session", false),
        ("X/Session", false),
        ("X\u{7f}Session", false),
    ] {
        let mut pool = make_pool(vec![make_member("mymodel")]);
        pool["affinity"] = serde_json::json!({ "mode": "session", "header_name": name });
        let result = valid_doc().pool("mypool", pool).refusals();
        if accepted {
            assert!(result.is_ok(), "valid field-name {name:?}: {result:?}");
        } else {
            let errors = result.expect_err("invalid HTTP field-name must fail validation");
            assert!(
                errors
                    .iter()
                    .any(|error| error.contains("affinity.header_name")),
                "{name:?}: {errors:?}"
            );
        }
    }
}

/// The provider a model names is core's connection library, so this cross-reference stays core's.
#[test]
fn test_pool_member_model_with_unresolvable_provider_is_not_unknown_model() {
    let doc = Doc::new()
        .provider("realprovider", proto_a(), "https://api.example.com")
        .model("definedmodel", make_model("ghostprovider", 10))
        .pool("mypool", make_pool(vec![make_member("definedmodel")]));
    let errs = doc.refusals().unwrap_err_or_default(
        "a model with an unresolvable provider must fail validation".to_string(),
    );

    assert!(
        errs.iter().any(|e| e.contains("definedmodel")
            && e.contains("references unknown provider")
            && e.contains("ghostprovider")),
        "expected the model-level unknown-provider error; got: {errs:?}"
    );

    assert!(
        !errs
            .iter()
            .any(|e| e.contains("references unknown model 'definedmodel'")),
        "a defined model must not be reported as an unknown model; got: {errs:?}"
    );

    assert!(
        errs.iter().any(|e| e.contains("mypool")
            && e.contains("definedmodel")
            && e.contains("provider is unresolvable")),
        "expected a pool-member 'provider is unresolvable' diagnostic; got: {errs:?}"
    );
}

// A pool member naming no model of the block (BUSBAR-3105) is the llm plane's refusal of its block:
// plane-llm `pools_block::the_plane_refuses_what_core_refused` ("pool 'smart' references unknown
// model 'nope'").

/// A core-only configuration with the one provider `prov` the hook cases share.
fn hooks_provider() -> HashMap<String, config::ProviderCfg> {
    let mut providers = HashMap::new();
    providers.insert(
        "prov".to_string(),
        make_provider(proto_a(), "https://api.example.com", "API_KEY"),
    );
    providers
}

/// The llm plane's block of the hook cases: model `m1` and pool `p1` over it, attaching `hooks`.
fn hooks_doc(hooks: &[&str]) -> Doc {
    let mut pool = make_pool(vec![make_member("m1")]);
    if !hooks.is_empty() {
        pool["hooks"] = serde_json::json!(hooks);
    }
    Doc::new()
        .provider("prov", proto_a(), "https://api.example.com")
        .model("m1", make_model("prov", 4))
        .pool("p1", pool)
}

fn plugin_pool_cfg(plugin: &str) -> RootCfg {
    let mut cfg = hooks_doc(&["h"]).cfg();
    cfg.hooks.insert("h".to_string(), gate_hook(plugin, 150));
    cfg
}

fn gate_hook(plugin: &str, timeout_ms: u64) -> config::HookCfg {
    config::HookCfg {
        kind: config::HookKind::Gate,
        plugin: plugin.to_string(),
        timeout_ms,
        output_window_bytes: None,
        on_error: Some("weighted".to_string()),
        prompt: config::PromptAccess::No,
        user: config::UserAccess::No,
        priority: 0,
        settings: Default::default(),
        on_empty: None,
        global: false,
        default: false,
        signals: Vec::new(),
        groups: Vec::new(),
        phase: Vec::new(),
        child_dispatch: None,
        expose_message: false,
    }
}

fn hooks_test_cfg() -> RootCfg {
    make_root_cfg(hooks_provider())
}

#[test]
fn test_pool_and_all_pools_undefined_hook_ref_rejected() {
    let mut cfg = hooks_doc(&["no-such-hook"]).cfg();

    cfg.global_hooks.push("also-missing".to_string());
    let errs = validate(&cfg).expect_err("undefined hook references must fail validate");
    let joined = errs.join("\n");
    assert!(
        joined.contains("no-such-hook") && joined.contains("unknown hook"),
        "the pool reference to an undefined hook must be named: {joined}"
    );
    assert!(
        joined.contains("also-missing"),
        "the all-pools reference to an undefined hook must be named: {joined}"
    );
}

#[test]
fn test_hook_on_error_unknown_name_rejected() {
    let mut cfg = hooks_test_cfg();
    let mut h = gate_hook("test-hook", 150);
    h.on_error = Some("nonexistent".to_string());
    cfg.hooks.insert("a".to_string(), h);
    let errs = validate(&cfg).expect_err("an unknown on_error name must be rejected");
    assert!(
        errs.iter()
            .any(|e| e.contains("unknown fallback 'nonexistent'")),
        "{errs:?}"
    );
}

#[test]
fn test_hook_on_error_tap_fallback_rejected() {
    let mut cfg = hooks_test_cfg();
    let mut gate = gate_hook("test-hook", 150);
    gate.on_error = Some("watcher".to_string());
    let mut tap = gate_hook("test-hook", 150);
    tap.kind = config::HookKind::Tap;
    cfg.hooks.insert("a".to_string(), gate);
    cfg.hooks.insert("watcher".to_string(), tap);
    let errs = validate(&cfg).expect_err("a tap fallback must be rejected");
    assert!(
        errs.iter()
            .any(|e| e.contains("fallback 'watcher' is a tap")),
        "{errs:?}"
    );
}

#[test]
fn test_hook_on_error_cycle_rejected() {
    let mut cfg = hooks_test_cfg();
    let mut a = gate_hook("test-hook", 150);
    a.on_error = Some("b".to_string());
    let mut b = gate_hook("test-hook", 150);
    b.on_error = Some("a".to_string());
    cfg.hooks.insert("a".to_string(), a);
    cfg.hooks.insert("b".to_string(), b);
    let errs = validate(&cfg).expect_err("an on_error cycle must be rejected");
    assert!(
        errs.iter().any(|e| e.contains("does not terminate")),
        "{errs:?}"
    );

    let mut cfg = hooks_test_cfg();
    let mut selfy = gate_hook("test-hook", 150);
    selfy.on_error = Some("s".to_string());
    cfg.hooks.insert("s".to_string(), selfy);
    let errs = validate(&cfg).expect_err("a self-referencing on_error must be rejected");
    assert!(
        errs.iter().any(|e| e.contains("does not terminate")),
        "{errs:?}"
    );
}

#[test]
fn test_hook_on_error_terminating_chain_ok() {
    let mut cfg = hooks_test_cfg();
    let mut a = gate_hook("test-hook", 150);
    a.on_error = Some("b".to_string());
    let b = gate_hook("test-hook", 150);
    cfg.hooks.insert("a".to_string(), a);
    cfg.hooks.insert("b".to_string(), b);
    if let Err(errs) = validate(&cfg) {
        assert!(
            !errs.iter().any(|e| e.contains("on_error")),
            "a terminating chain must not trip the on_error rule; got: {errs:?}"
        );
    }

    let mut cfg = hooks_test_cfg();
    let mut c = gate_hook("test-hook", 150);
    c.on_error = Some("cheapest".to_string());
    cfg.hooks.insert("c".to_string(), c);
    if let Err(errs) = validate(&cfg) {
        assert!(
            !errs.iter().any(|e| e.contains("on_error")),
            "a strategy fallback must be accepted when a ranking row is linked; got: {errs:?}"
        );
    }
}

#[test]
fn test_hook_reserved_name_rejected() {
    crate::dist_root_install::install();
    crate::root::test_plugins::bind_operator();
    for reserved in [
        "weighted",
        "cheapest",
        "fastest",
        "least_busy",
        "usage",
        config::operator_provider(),
    ] {
        let mut providers = HashMap::new();
        providers.insert(
            "prov".to_string(),
            make_provider(proto_a(), "https://api.example.com", "API_KEY"),
        );
        let mut cfg = make_root_cfg(providers);
        cfg.hooks
            .insert(reserved.to_string(), gate_hook("test-hook", 150));
        let errs = validate(&cfg).expect_err("a reserved hook name must be rejected");
        assert!(
            errs.iter()
                .any(|e| e.contains(&format!("hook '{reserved}'")) && e.contains("reserved")),
            "reserved hook name '{reserved}' must be rejected by name; got: {errs:?}"
        );
    }
}

#[test]
fn test_hook_at_most_one_default() {
    let mut providers = HashMap::new();
    providers.insert(
        "prov".to_string(),
        make_provider(proto_a(), "https://api.example.com", "API_KEY"),
    );
    let mut two = gate_hook("test-hook", 150);
    two.default = true;
    let mut cfg = make_root_cfg(providers);
    cfg.hooks.insert("rank_a".to_string(), two.clone());
    cfg.hooks.insert("rank_b".to_string(), two);
    let errs = validate(&cfg).expect_err("two defaults must be rejected");
    assert!(
        errs.iter()
            .any(|e| e.contains("default: true") && e.contains("rank_a") && e.contains("rank_b")),
        "the error must name both offending defaults; got: {errs:?}"
    );

    cfg.hooks.remove("rank_b");
    if let Err(errs) = validate(&cfg) {
        assert!(
            !errs.iter().any(|e| e.contains("more than one hook sets")),
            "a single default must not trip the at-most-one rule; got: {errs:?}"
        );
    }
}

#[test]
fn test_hook_default_on_tap_rejected() {
    let mut providers = HashMap::new();
    providers.insert(
        "prov".to_string(),
        make_provider(proto_a(), "https://api.example.com", "API_KEY"),
    );
    let mut tap = gate_hook("test-hook", 150);
    tap.kind = config::HookKind::Tap;
    tap.default = true;
    let mut cfg = make_root_cfg(providers);
    cfg.hooks.insert("watcher".to_string(), tap);
    let errs = validate(&cfg).expect_err("default tap must be rejected");
    assert!(
        errs.iter()
            .any(|e| e.contains("watcher") && e.contains("default") && e.contains("tap")),
        "error must name the default tap; got: {errs:?}"
    );
}

#[test]
fn test_hook_nonreserved_name_ok() {
    let mut providers = HashMap::new();
    providers.insert(
        "prov".to_string(),
        make_provider(proto_a(), "https://api.example.com", "API_KEY"),
    );
    let mut cfg = make_root_cfg(providers);
    cfg.hooks
        .insert("compress".to_string(), gate_hook("test-hook", 150));
    if let Err(errs) = validate(&cfg) {
        assert!(
            !errs.iter().any(|e| e.contains("reserved")),
            "a non-reserved hook name must not trip the reserved-name rule; got: {errs:?}"
        );
    }
}

#[test]
fn test_hook_with_plugin_ref_passes_structural_rule() {
    let cfg = plugin_pool_cfg("my-hook-plugin");
    if let Err(errs) = validate(&cfg) {
        assert!(
            !errs
                .iter()
                .any(|e| e.contains("hook 'h'") && e.contains("names no plugin")),
            "a hook naming a plugin must pass the structural hook rule; got: {errs:?}"
        );
    }
}

#[test]
fn test_hook_requires_plugin_ref() {
    let cfg = plugin_pool_cfg("   ");
    let errs = validate(&cfg)
        .unwrap_err_or_default("a hook with no plugin ref must fail validation".to_string());
    assert!(
        errs.iter()
            .any(|e| e.contains("hook 'h'") && e.contains("names no plugin")),
        "an empty plugin ref must be reported; got: {errs:?}"
    );
}

trait UnwrapErrOrDefault {
    fn unwrap_err_or_default(self, msg: String) -> Vec<String>;
}
impl UnwrapErrOrDefault for Result<(), Vec<String>> {
    fn unwrap_err_or_default(self, msg: String) -> Vec<String> {
        self.err().unwrap_or_else(|| panic!("{msg}"))
    }
}

fn make_provider_allow_hosts(base_url: &str, hosts: &[&str]) -> config::ProviderCfg {
    let mut p = make_provider(proto_b(), base_url, "API_KEY");
    p.allow_metadata_hosts = hosts.iter().map(|s| s.to_string()).collect();
    p
}

#[test]
fn test_local_upstreams_allowed_by_default_no_flag() {
    for base in [
        "http://localhost:11434",
        "http://127.0.0.1",
        "http://127.0.0.1:11434",
        "http://\x310.0.0.5:8000",
        "http://\x3192.168.1.50:1234",
        "http://\x3172.16.3.4:8000",
        "http://\x3100.64.0.5:8000",
        "http://[::1]:11434",
        "https://localhost",
        "https://localhost:11434",
    ] {
        let mut providers = HashMap::new();
        providers.insert(
            "local".to_string(),
            make_provider(proto_b(), base, "API_KEY"),
        );
        let cfg = make_root_cfg(providers);
        assert!(
            validate(&cfg).is_ok(),
            "local base_url '{base}' should validate with no flag, got: {:?}",
            validate(&cfg)
        );
    }
}

#[test]
fn test_scheme_rule_public_http_rejected_https_allowed() {
    let mut providers = HashMap::new();
    providers.insert(
        "pub".to_string(),
        make_provider(proto_b(), "http://api.example.com", "API_KEY"),
    );
    let cfg = make_root_cfg(providers);
    let errs = validate(&cfg).expect_err("public http base_url must be rejected");
    assert!(
        errs.iter()
            .any(|e| e.contains("must use a secure connection for a public host")),
        "expected the public-host https diagnostic; got: {errs:?}"
    );

    for ok in ["https://api.example.com", "http://\x310.0.0.5:8000"] {
        let mut providers = HashMap::new();
        providers.insert("p".to_string(), make_provider(proto_b(), ok, "API_KEY"));
        let cfg = make_root_cfg(providers);
        assert!(
            validate(&cfg).is_ok(),
            "'{ok}' must validate (public https / local http); got: {:?}",
            validate(&cfg)
        );
    }
}

#[test]
fn test_metadata_blocked_by_default_every_form() {
    for base in [
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/",
        "https://169.254.170.2/v2/credentials",
        "https://\x3100.100.100.200/",
        "https://168.63.129.16/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "https://[fd00:ec2::254]/",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://metadata.tencentyun.com/",
        "https://instance-data/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/",
        "http://[::169.254.169.254]/",
        "http://2852039166/",
        "https://169%2E254%2E169%2E254/",
        "https://169.254.169.254./",
    ] {
        assert!(
            ssrf_blocked_host(base, &[], false, &[]).is_some(),
            "metadata target '{base}' must be blocked by default"
        );

        let mut providers = HashMap::new();
        providers.insert("p".to_string(), make_provider(proto_b(), base, "API_KEY"));
        let cfg = make_root_cfg(providers);
        let errs =
            validate(&cfg).expect_err(&format!("metadata base_url '{base}' must fail validation"));
        assert!(
            errs.iter()
                .any(|e| e.contains("blocked cloud-metadata host")),
            "expected a metadata-host error for '{base}'; got: {errs:?}"
        );
    }
}

/// A provider whose base_url is a cloud-metadata endpoint is refused whatever carve-out the
/// configuration writes: the carve-out itself is refused (BUSBAR-3136), and the base_url refusal no
/// longer offers one.
#[test]
fn test_a_metadata_base_url_is_refused_whatever_is_carved() {
    for base in [
        "https://169.254.169.254/",
        "https://metadata.google.internal/",
        "https://\x3100.100.100.200/",
        "https://168.63.129.16/",
        "https://[fd00:ec2::254]/",
    ] {
        let mut providers = HashMap::new();
        providers.insert(
            "meta".to_string(),
            make_provider_allow_hosts(base, &["169.254.169.254"]),
        );
        let mut cfg = make_root_cfg(providers);
        cfg.allow_all_metadata = true;
        let errs = validate(&cfg).expect_err("a metadata base_url is refused");
        assert!(
            errs.iter()
                .any(|e| e.contains("targets a blocked cloud-metadata host")
                    && e.contains("no configuration admits them")
                    && !e.contains("allow_metadata_hosts")),
            "{base}: {errs:?}"
        );
    }
}

#[test]
fn test_blocked_metadata_hosts_extends_denylist() {
    for base in [
        "https://\x310.99.99.99/",
        "https://[::ffff:\x310.99.99.99]/",
    ] {
        assert!(
            ssrf_blocked_host(base, &[], false, &["\x310.99.99.99".to_string()]).is_some(),
            "'{base}' must be blocked once \x310.99.99.99 is in blocked_metadata_hosts"
        );
    }

    assert!(
        ssrf_blocked_host(
            "https://\x310.0.0.1/",
            &[],
            false,
            &["\x310.99.99.99".to_string()]
        )
        .is_none(),
        "an un-listed private host must stay allowed"
    );

    assert!(
        ssrf_blocked_host(
            "https://metadata.mycloud.example/",
            &[],
            false,
            &["metadata.mycloud.example".to_string()]
        )
        .is_some(),
        "a listed metadata hostname must be blocked"
    );

    let mut providers = HashMap::new();
    providers.insert(
        "p".to_string(),
        make_provider(proto_b(), "https://\x310.99.99.99/", "API_KEY"),
    );
    let cfg = make_root_cfg_with_blocked(providers, vec!["\x310.99.99.99".to_string()]);
    let errs = validate(&cfg)
        .expect_err("a base_url listed in blocked_metadata_hosts must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("blocked cloud-metadata host") && e.contains("\x310.99.99.99")),
        "expected a metadata-host error for the listed host; got: {errs:?}"
    );
}

#[test]
fn test_public_targets_unaffected() {
    for base in [
        "https://api.vendor-a.example.com",
        "https://api.acme.example.com/v1/messages",
        "https://8.8.8.8/",
    ] {
        assert!(ssrf_blocked_host(base, &[], false, &[]).is_none());
        assert!(ssrf_blocked_host(base, &[], true, &[]).is_none());
        let mut providers = HashMap::new();
        providers.insert("p".to_string(), make_provider(proto_b(), base, "API_KEY"));
        let cfg = make_root_cfg(providers);
        assert!(
            validate(&cfg).is_ok(),
            "public https '{base}' must validate"
        );
    }
}

#[test]
fn test_path_override_composition_under_metadata_rules() {
    let mut ok = make_provider(proto_b(), "http://localhost:11434", "API_KEY");
    ok.path = Some("/v1/chat/completions".to_string());
    let mut providers = HashMap::new();
    providers.insert("local".to_string(), ok);
    let cfg = make_root_cfg(providers);
    assert!(
        validate(&cfg).is_ok(),
        "local http base_url + leading-slash path should validate, got: {:?}",
        validate(&cfg)
    );

    let mut evil = make_provider(proto_b(), "https://api.example.com", "API_KEY");
    evil.path = Some(".169.254.169.254/latest".to_string());
    let mut providers = HashMap::new();
    providers.insert("evil".to_string(), evil);
    let cfg = make_root_cfg(providers);
    validate(&cfg).expect_err("authority-fusing path must be rejected");

    let mut p = make_provider(proto_b(), "https://api.example.com/api/paas/v4", "API_KEY");
    p.path = Some("/chat/completions".to_string());
    let mut providers = HashMap::new();
    providers.insert("ok".to_string(), p);
    let cfg = make_root_cfg(providers);
    assert!(
        validate(&cfg).is_ok(),
        "well-formed leading-slash path on a public host must validate"
    );
}
/// The llm plane's block of the money cases: provider `p`, each of `model_names` (10 slots), and
/// `pool1` over the first.
fn cost_doc(model_names: &[&str]) -> Doc {
    let mut doc = Doc::new().provider("p", proto_a(), "https://api.example.com");
    for name in model_names {
        doc = doc.model(name, make_model("p", 10));
    }
    if let Some(first) = model_names.first() {
        doc = doc.pool("pool1", make_pool(vec![make_member(first)]));
    }
    doc
}

fn cost_cfg(model_names: &[&str]) -> RootCfg {
    cost_doc(model_names).cfg()
}

/// The llm plane as the registry declares it: the classes its card prices.
fn llm_plane() -> &'static busbar_kernel::plane_driver::registry::PlaneDecl {
    // The registry holds the admitted plane images' rows only once the start stage has published
    // them: a test whose first read is this one installs the distribution first.
    crate::dist_root_install::install();
    busbar_kernel::plane_driver::registry::plane_decl_for(
        busbar_kernel::plane_driver::dispatch::fallback_key(),
    )
    .expect("the actual llm plane is registered")
}

/// The classes the llm plane's card prices (its billable classes less its fee units), in
/// declaration order.
fn llm_priced_classes() -> Vec<&'static str> {
    let plane = llm_plane();
    plane
        .billable_classes
        .iter()
        .map(|class| class.class)
        .filter(|class| !plane.fee_units.contains(class))
        .collect()
}

/// A card lane in the 1.6.0 form (`units.<class>`, the exact figures as written: integers, or
/// decimal strings) completed with an explicit `0` for every class the plane declares that `units`
/// leaves out (as migrate writes a 1.5.5 lane, D_LEGACY_CLASS).
fn lane(units: serde_json::Value) -> serde_json::Value {
    let mut units = units;
    for class in llm_priced_classes() {
        if units.get(class).is_none() {
            units[class] = serde_json::json!(0);
        }
    }
    serde_json::json!({ "units": units })
}

/// The 1.5.5 fully-written entry (input 3, output 15, cache_read 0.3, cache_write 3.75 micro-units
/// per token) in the 1.6.0 lane form, every other class at 0.
fn priced_entry() -> serde_json::Value {
    lane(serde_json::json!({
        "input": 3, "output": 15, "cache_read": "0.3", "cache_write": "3.75"
    }))
}

/// A card naming each of `entries` at the all-zero lane.
fn rate_card_of(entries: &[&str]) -> serde_json::Value {
    let mut card = serde_json::Map::new();
    for name in entries {
        card.insert(name.to_string(), lane(serde_json::json!({})));
    }
    serde_json::Value::Object(card)
}

/// The paste-ready stub line the refusal prints for an unpriced model of the llm plane's card:
/// every class the plane declares at 0, under `units`, in declaration order. `key` is the
/// already-aligned `name:` column.
fn llm_stub(key: &str) -> String {
    let zero = llm_priced_classes()
        .into_iter()
        .map(|class| format!("{class}: 0"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("    {key} {{ units: {{ {zero} }} }}\n")
}

/// The completeness refusal of the llm plane's card (the 1.5.5 sentence, at the card's 1.6.0 path),
/// as the diagnostics catalogue renders it under its code (BUSBAR-3118, its docs link on the head
/// line).
fn llm_card_incomplete(n: usize, stubs: &[String]) -> String {
    let has = if n == 1 { " has" } else { "s have" };
    let detail = format!(
        "pools.rate_card is present but {n} configured model{has} no rate entry (rate_card is \
         AUTHORITATIVE and COMPLETE: you either price nothing or price everything).\n\
         Paste these under pools.rate_card and fill in your rates (micro-units per token):\n\n"
    ) + &stubs.concat();
    busbar_kernel::diagnostics::coded::config_rate_card_invalid(detail).to_string()
}

#[test]
fn test_validate_completeness_refusal_precedes_the_unknown_model_error() {
    let doc = cost_doc(&["a", "b", "c"]).block("rate_card", rate_card_of(&["a", "nope"]));
    let errors = doc
        .refusals()
        .expect_err("a partial card with an unknown model is refused");
    assert_eq!(errors.len(), 2, "{errors:?}");
    assert_eq!(
        errors[0],
        llm_card_incomplete(2, &[llm_stub("b:"), llm_stub("c:")]),
    );
    assert!(
        errors[1].starts_with("pools.rate_card names model 'nope'"),
        "{errors:?}"
    );
}

#[test]
fn test_validate_missing_rates_warn_but_unknown_models_still_refuse() {
    let doc = cost_doc(&["claude-opus-4"]).block("rate_card", rate_card_of(&["some-other-model"]));
    let joined = doc
        .refusals()
        .expect_err("an unknown rate-card model remains invalid")
        .join("\n");
    assert!(
        joined.contains("pools.rate_card is present but 1 configured model has no rate entry")
            && joined.contains(&llm_stub("claude-opus-4:")),
        "the configured model the card does not name is refused with a stub: {joined}"
    );

    assert!(
        joined.contains("pools.rate_card names model 'some-other-model'")
            && joined.contains("not defined under pools.models:"),
        "a card entry for an unknown model must error: {joined}"
    );

    let doc_ok = cost_doc(&["claude-opus-4"]).block("rate_card", rate_card_of(&["claude-opus-4"]));
    assert!(
        doc_ok.refusals().is_ok(),
        "a complete rate card passes; got: {:?}",
        doc_ok.refusals()
    );

    let doc_absent = cost_doc(&["claude-opus-4"]);
    assert!(doc_absent.refusals().is_ok());
}

#[test]
fn test_validate_unpriced_class_with_billing_on_refuses_boot() {
    let doc = cost_doc(&["claude-opus-4"])
        .model("some-priced-model", make_model("p", 10))
        .block("rate_card", rate_card_of(&["some-priced-model"]));
    let errors = doc
        .refusals()
        .expect_err("a present card silent about a configured model refuses boot");
    assert_eq!(
        errors,
        vec![llm_card_incomplete(1, &[llm_stub("claude-opus-4:")])],
        "the refusal names the unpriced model with a stub"
    );
}

#[test]
fn test_validate_absent_card_boots_free_no_refusal() {
    let doc = cost_doc(&["claude-opus-4", "claude-sonnet-4"]);
    assert!(
        doc.document()["pools"].get("rate_card").is_none(),
        "the fixture must start with no rate_card (billing off)"
    );
    assert!(
        doc.refusals().is_ok(),
        "billing off (no rate_card) must NOT refuse boot; got: {:?}",
        doc.refusals()
    );
}

/// 1.5.5 refused a float rate the card could not hold at validation; the 1.6.0 card is written
/// exactly (an integer, or a decimal string), so such a rate is refused where it is read, naming the
/// model, the class and the rate as written.
#[test]
fn test_validate_rate_card_refuses_a_rate_the_card_cannot_hold() {
    for (class, v) in [
        ("input", "0.0004"),
        ("output", "0.00009313"),
        ("cache_write", "20000000000000000"),
        ("input", "0.0005"),
        ("output", "0.0015"),
        ("cache_write", "0.5005"),
    ] {
        let mut entry = priced_entry();
        entry["units"][class] = serde_json::json!(v);
        let errs = cost_doc(&["m"])
            .block("rate_card", serde_json::json!({ "m": entry }))
            .refusals()
            .expect_err("a rate the card cannot hold must refuse boot");
        assert!(
            errs.iter().any(|e| e.contains("rate_card")
                && e.contains("'m'")
                && e.contains(class)
                && e.contains(&format!("`{v}` micro-units per unit"))),
            "must name the model, class and rate ({class} = {v}): {errs:?}"
        );
    }

    let mut entry = priced_entry();
    entry["units"]["input"] = serde_json::json!("0.001");
    entry["units"]["cache_read"] = serde_json::json!(0);
    let doc = cost_doc(&["m"]).block("rate_card", serde_json::json!({ "m": entry }));
    assert!(doc.refusals().is_ok(), "{:?}", doc.refusals());
}

#[test]
fn test_validate_rate_card_refuses_naming_every_missing_model() {
    let doc = cost_doc(&["alpha", "long-model-name"]).block("rate_card", rate_card_of(&[]));
    let errors = doc
        .refusals()
        .expect_err("a present empty card refuses every configured model");
    assert_eq!(
        errors,
        vec![llm_card_incomplete(
            2,
            &[llm_stub("alpha:          "), llm_stub("long-model-name:")]
        )],
        "the refusal names every missing model, aligned"
    );
}

#[test]
fn test_validate_rate_card_keyed_by_config_name_not_upstream() {
    let mut smart = make_model("p", 10);
    smart["upstream_model"] = serde_json::json!("gpt-5");
    let doc = Doc::new()
        .provider("p", proto_a(), "https://api.example.com")
        .model("smart", smart)
        .pool("pool1", make_pool(vec![make_member("smart")]));

    let priced = doc.clone().block("rate_card", rate_card_of(&["smart"]));
    assert!(
        priced.refusals().is_ok(),
        "the card is keyed by config model name; got: {:?}",
        priced.refusals()
    );

    let errs = doc
        .block("rate_card", rate_card_of(&["gpt-5"]))
        .refusals()
        .expect_err("pricing the upstream name must fail");
    let joined = errs.join("\n");
    assert!(
        joined.contains("smart:"),
        "stub names the config model: {joined}"
    );
    assert!(
        joined.contains("pools.rate_card names model 'gpt-5'"),
        "the upstream-keyed entry is flagged unknown: {joined}"
    );
}

/// 1.5.5 refused NaN, negative and infinite float rates at validation; the 1.6.0 card holds none
/// of them (no float is read), so each is refused where it is read, and a well-formed `0` is not.
#[test]
fn test_validate_rate_card_rejects_nan_and_negative_rates() {
    for (class, bad) in [
        ("input", serde_json::json!("NaN")),
        ("output", serde_json::json!(-1)),
        ("cache_read", serde_json::json!("inf")),
    ] {
        let mut entry = lane(serde_json::json!({ "cache_write": 0 }));
        entry["units"][class] = bad.clone();
        let errs = cost_doc(&["m"])
            .block("rate_card", serde_json::json!({ "m": entry }))
            .refusals()
            .expect_err("NaN/negative/infinite rates must fail");
        let joined = errs.join("\n");
        assert!(
            joined.contains("rate_card") && joined.contains("'m'") && joined.contains(class),
            "{class} = {bad}: {joined}"
        );
        assert!(
            !joined.contains("cache_write"),
            "a well-formed tier (0) must not error: {joined}"
        );
    }
}

#[test]
fn test_rate_card_open_class_grammar_is_exact_and_refuses_a_retired_rate_field() {
    #[allow(clippy::result_large_err)] // the parser's own error type
    let parse = |y: &str| {
        busbar_contract::yaml::from_str::<std::collections::BTreeMap<String, config::RateEntryCfg>>(
            y,
        )
    };
    let card = parse("m: { units: { search_units: 2000, hops: \"0.5\" } }\n").expect("parses");
    let units = &card["m"].units;
    assert_eq!(units["search_units"].nanos_per_unit(), 2_000_000);
    assert_eq!(units["hops"].nanos_per_unit(), 500);
    let round_trip = busbar_contract::yaml::to_string(&card).expect("serializes");
    assert_eq!(
        parse(&round_trip).expect("re-parses"),
        card,
        "exact both ways: {round_trip}"
    );
    assert!(
        parse("m: { units: { hops: 0.5 } }\n").is_err(),
        "a bare float is not exact"
    );
    assert!(
        parse("m: { units: { hops: \"0.0001\" } }\n").is_err(),
        "finer than a nano-unit"
    );
    assert!(parse("m: { units: { hops: -1 } }\n").is_err(), "negative");
    assert!(
        parse("m: { units: { hops: 1 }, typo_utok: 1 }\n").is_err(),
        "deny_unknown_fields stays"
    );

    // One class, one price: a lane writing a 1.5.5 rate field beside `units` is refused, naming the
    // field and the upgrade that converts a 1.5.5 card, rather than one figure silently winning.
    // BREAKING-RELEASE: the field is no key of a 1.6.0 entry, so the parse refuses it (the retired
    // "priced twice" validation text named the class instead).
    let mut entry = lane(serde_json::json!({ "output": 5 }));
    entry["input_utok"] = serde_json::json!(1);
    entry["units"]["input"] = serde_json::json!(2);
    let joined = cost_doc(&["m"])
        .block("rate_card", serde_json::json!({ "m": entry }))
        .refusals()
        .expect_err("a retired rate field must fail")
        .join("\n");
    assert!(
        joined.contains("unknown field `input_utok`: a rate card entry")
            && joined.contains("upgrade the first 1.6.0 boot runs"),
        "{joined}"
    );
}

#[test]
fn test_validate_all_zero_rate_card_warns_but_does_not_fail() {
    use tracing_subscriber::layer::SubscriberExt as _;

    let doc = cost_doc(&["priced-model", "free-by-accident"]);
    let with_card = |free: serde_json::Value| {
        doc.clone().block(
            "rate_card",
            serde_json::json!({ "priced-model": priced_entry(), "free-by-accident": free }),
        )
    };

    let cap = WarnCapture::default();
    let subscriber = tracing_subscriber::registry().with(cap.clone());
    let result = tracing::subscriber::with_default(subscriber, || {
        with_card(lane(serde_json::json!({}))).refusals()
    });

    assert!(
        result.is_ok(),
        "an all-zero rate_card entry is a WARNING, not a hard error (a free model is legal); got: {result:?}"
    );

    let msgs = cap.messages();
    assert!(
        msgs.iter()
            .any(|m| m.contains("free-by-accident") && m.contains("every tier at zero")),
        "an all-zero-priced model must WARN, naming the model: {msgs:?}"
    );

    assert!(
        !msgs.iter().any(|m| m.contains("priced-model")),
        "a model with non-zero rates must NOT warn: {msgs:?}"
    );
    let unit = llm_priced_classes()
        .into_iter()
        .find(|class| !busbar_contract::test_units::RESERVED_UNITS.contains(class))
        .expect("the actual plane declares a non-token billable unit");
    let paid_units = WarnCapture::default();
    let subscriber = tracing_subscriber::registry().with(paid_units.clone());
    tracing::subscriber::with_default(subscriber, || {
        with_card(lane(serde_json::json!({ (unit): 1 }))).refusals()
    })
    .expect("a model with a priced non-token unit remains legal");
    assert!(
        !paid_units
            .messages()
            .iter()
            .any(|m| m.contains("free-by-accident") && m.contains("every tier at zero")),
        "a non-zero unit price must suppress the all-free warning: {:?}",
        paid_units.messages()
    );
}

/// #77(5), as SDK rc.2 settles it (owner, M2 of d90ca20481: "every declared thing may stay unpriced
/// (recorded, not billed, never refuses a configuration)"; it replaces INTERFACE-MOVE row 10's
/// price-required refusal, RULING lane 1A money 24 Nov 20:5x): a lane that leaves a declared class
/// out is NOT refused at config apply, and the applied card states that class at an explicit 0, so
/// the money layer bills it nothing rather than refusing it unpriced. Pricing it is the operator's
/// explicit rate.
#[test]
fn test_validate_rate_card_entry_omitting_a_class_applies_and_bills_it_nothing() {
    let doc = cost_doc(&["claude-sonnet"]).block(
        "rate_card",
        serde_json::json!({ "claude-sonnet": { "units": { "input": 3, "output": 15 } } }),
    );
    assert!(
        doc.refusals().is_ok(),
        "an unpriced thing never refuses a configuration: {:?}",
        doc.refusals().err()
    );

    let priced = |card: &std::collections::BTreeMap<String, config::RateEntryCfg>,
                  units: &std::collections::BTreeMap<String, u64>| {
        let lane = card
            .keys()
            .find(|key| key.ends_with("claude-sonnet"))
            .expect("the card names the lane")
            .clone();
        let model = busbar_kernel::cost::CostBasis::resolve_parts(
            Some(card),
            0,
            &std::collections::BTreeMap::new(),
        );
        let entry = units.iter().fold(
            busbar_kernel_ledger::cost::LedgerEntry::new(lane.as_str(), 0),
            |entry, (class, count)| entry.with_whole(class, *count),
        );
        busbar_kernel_ledger::cost::price_ledger(
            &[entry],
            &busbar_kernel_ledger::cost::History::opening(model.rate_card().clone(), 0),
        )
    };
    let a_day_of_cache_reads =
        std::collections::BTreeMap::from([("cache_read".to_string(), 10_000_000u64)]);
    let applied = doc.cfg().rate_card.expect("the applied card is present");
    assert_eq!(
        priced(&applied, &a_day_of_cache_reads)
            .expect("the applied card states cache_read at 0: recorded, never refused unpriced")
            .micros_i64()
            .expect("the fixture fits"),
        0,
        "ten million cache-read tokens on a lane that prices no cache_read are recorded and billed \
         nothing"
    );

    let full: config::RateEntryCfg = busbar_contract::yaml::from_str(
        "units: { input: 3, output: 15, cache_read: \"0.3\", cache_write: \"3.75\" }\n",
    )
    .unwrap();
    assert_eq!(
        priced(
            &std::collections::BTreeMap::from([("claude-sonnet".to_string(), full)]),
            &a_day_of_cache_reads
        )
        .expect("the lane prices cache_read")
        .micros_i64()
        .expect("the fixture fits"),
        3_000_000,
        "an operator's explicit cache_read rate bills it: three whole units (1e6 micro-units each)"
    );
}

#[test]
fn test_validate_rate_card_entry_with_explicit_zero_tiers_is_free_not_unpriced() {
    let doc = cost_doc(&["claude-sonnet"]).block(
        "rate_card",
        serde_json::json!({
            "claude-sonnet": lane(serde_json::json!({
                "input": 3, "output": 15, "cache_read": 0, "cache_write": 0
            }))
        }),
    );
    assert!(
        doc.refusals().is_ok(),
        "#77(5): free is an EXPLICIT zero row — a tier the operator WROTE as 0 is priced, and \
         priced at nothing is legal: {:?}",
        doc.refusals().err()
    );
}

#[test]
fn test_validate_rate_card_entry_all_four_explicit_zeros_still_only_warns() {
    let doc = cost_doc(&["free-on-purpose"]).block(
        "rate_card",
        serde_json::json!({
            "free-on-purpose": lane(serde_json::json!({
                "input": 0, "output": 0, "cache_read": 0, "cache_write": 0
            }))
        }),
    );
    assert!(
        doc.refusals().is_ok(),
        "an EXPLICITLY all-zero entry is a deliberate free model: {:?}",
        doc.refusals().err()
    );
}

#[test]
fn test_validate_allows_a_flat_card_beside_a_plane_with_no_card_of_its_own() {
    let doc = cost_doc(&["claude-sonnet"]).block(
        "rate_card",
        serde_json::json!({ "claude-sonnet": priced_entry() }),
    );
    let mut cfg = doc.cfg();
    cfg.plane_sections.insert("plane-a");
    cfg.endpoint_resources.insert(
        "plane-a",
        std::sync::Arc::new(("plane-a", busbar_contract::yaml::Value::Null)),
    );
    assert!(
        validate(&cfg).is_ok(),
        "a plane with no card of its own is unbilled, not refused: {:?}",
        validate(&cfg).err()
    );
}

/// A plane card's refusal is said once, on the card's own path: no completeness stub for the lane
/// it names and no dead-model entry beside it.
#[test]
fn test_validate_holds_a_plane_card_to_the_card_shape_and_leaves_the_flat_plane_off() {
    let mut bad = priced_entry();
    bad["units"]["input"] = serde_json::json!(-1);
    let errs = cost_doc(&["claude-sonnet"])
        .block("rate_card", serde_json::json!({ "claude-sonnet": bad }))
        .refusals()
        .expect_err("a negative plane rate is refused");
    assert_eq!(errs.len(), 1, "one error: {errs:?}");
    assert!(
        errs[0].contains("pools.rate_card")
            && errs[0].contains("'claude-sonnet'")
            && errs[0].contains("a rate cannot be negative (got -1)"),
        "on the plane card's own path; no flat completeness stub, no dead-model entry: {errs:?}"
    );
}

#[test]
fn test_validate_allows_a_non_fallback_plane_when_billing_is_off() {
    let doc = cost_doc(&["claude-sonnet"]);
    assert!(
        doc.document()["pools"].get("rate_card").is_none(),
        "the fixture starts billing-off"
    );
    let mut cfg = doc.cfg();
    cfg.plane_sections.insert("plane-a");
    cfg.endpoint_resources.insert(
        "plane-a",
        std::sync::Arc::new(("plane-a", busbar_contract::yaml::Value::Null)),
    );
    assert!(
        validate(&cfg).is_ok(),
        "billing off must never refuse a configured plane: {:?}",
        validate(&cfg).err()
    );
}

/// The per-request fee is `pools.fees.per_request` (1.5.5 `per_request_fee:`, moved by migrate at
/// the same figure): a whole number of minor units, so a negative fee, which would credit every
/// request, is refused where it is read.
#[test]
fn test_validate_rejects_negative_per_request_fee() {
    let errs = cost_doc(&["m"])
        .block("fees", serde_json::json!({ "per_request": -1 }))
        .refusals()
        .expect_err("a negative per_request fee must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("per_request") && e.contains("-1")),
        "expected the negative-fee error naming the value; got: {errs:?}"
    );
    for ok in [0, 1, 250] {
        let doc = cost_doc(&["m"]).block("fees", serde_json::json!({ "per_request": ok }));
        assert!(doc.refusals().is_ok(), "per_request {ok} must validate");
        assert_eq!(
            doc.cfg()
                .plane_fees
                .values()
                .map(|fees| fees.per_request)
                .collect::<Vec<_>>(),
            [ok],
            "the fee is held at the figure written"
        );
    }
}

#[test]
fn test_validate_rejects_empty_store_module() {
    let mut cfg = cost_cfg(&["m"]);
    cfg.store = Some(config::StoreCfg {
        module: "   ".to_string(),
        settings: Default::default(),
        insecure_transport: None,
        private_reach: None,
    });
    let errs = validate(&cfg).expect_err("an empty store.module must fail validation");
    assert!(
        errs.iter()
            .any(|e| e.contains("store.module must be non-empty")),
        "expected the empty-store-module error; got: {errs:?}"
    );

    let cfg = cost_cfg(&["m"]);
    assert!(validate(&cfg).is_ok(), "store.module: memory must validate");
}

fn group(
    parent: Option<&str>,
    limits: Vec<busbar_kernel::config::groups::LimitCfg>,
) -> config::GroupCfg {
    config::GroupCfg {
        parent: parent.map(String::from),
        enabled: true,
        limits,
        ..Default::default()
    }
}

fn limit_requests_per_minute(amount: u64) -> busbar_kernel::config::groups::LimitCfg {
    busbar_kernel::config::groups::LimitCfg {
        of: None,
        metric: busbar_kernel::config::groups::LimitMetric::Requests,
        amount,
        per: Some(busbar_kernel::config::groups::LimitWindow::Minute),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }
}

#[test]
fn test_validate_groups_faults_are_named_with_fixes() {
    let mut cfg = cost_cfg(&["m"]);
    cfg.groups.insert(
        "bob".to_string(),
        group(Some("growth"), vec![limit_requests_per_minute(500)]),
    );
    let errs = validate(&cfg).expect_err("missing parent must fail");
    let joined = errs.join("\n");
    assert!(
        joined.contains("groups.bob names parent 'growth', which does not exist"),
        "missing parent is named: {joined}"
    );
    assert!(
        joined.contains("Paste this under groups")
            && joined.contains("growth:")
            && joined.contains("- { requests: 0, per: minute }"),
        "missing parent gets a paste-ready stub: {joined}"
    );

    let mut cfg = cost_cfg(&["m"]);
    cfg.groups.insert("a".to_string(), group(Some("b"), vec![]));
    cfg.groups.insert("b".to_string(), group(Some("a"), vec![]));
    let errs = validate(&cfg).expect_err("a groups cycle must fail");
    assert!(
        errs.iter()
            .any(|e| e.contains("CYCLIC") && e.contains("a -> b")),
        "the cycle diagnostic must name the path: {errs:?}"
    );

    let mut cfg = cost_cfg(&["m"]);
    for i in 0..10 {
        let parent = if i == 9 {
            None
        } else {
            Some(format!("g{}", i + 1))
        };
        cfg.groups.insert(
            format!("g{i}"),
            config::GroupCfg {
                parent,
                enabled: true,
                limits: vec![],
                ..Default::default()
            },
        );
    }
    validate(&cfg).expect("an acyclic chain of any depth must validate");

    let mut cfg = cost_cfg(&["m"]);
    let mut bad = limit_requests_per_minute(5);
    bad.scope = Some(busbar_contract::records::ScopeRef::of("pool", "nope"));
    cfg.groups
        .insert("team".to_string(), group(None, vec![bad]));
    let errs = validate(&cfg).expect_err("a dangling pool qualifier must fail");
    assert!(
        errs.iter()
            .any(|e| e.contains("groups.team.limits") && e.contains("`pool: nope`")),
        "the dangling pool is named: {errs:?}"
    );
    let mut cfg = cost_cfg(&["m"]);
    let mut tmpl = limit_requests_per_minute(5);
    tmpl.scope = Some(busbar_contract::records::ScopeRef::of("pool", "nope"));
    let mut g = group(None, vec![limit_requests_per_minute(5)]);
    g.child_default = Some(config::groups::ChildDefault { limits: vec![tmpl] });
    cfg.groups.insert("team".to_string(), g);
    let errs = validate(&cfg).expect_err("a dangling pool in child_default must fail");
    assert!(
        errs.iter()
            .any(|e| e.contains("groups.team.child_default.limits") && e.contains("`pool: nope`")),
        "the dangling child_default pool is named: {errs:?}"
    );
    let mut cfg = cost_cfg(&["m"]);
    let mut ok = limit_requests_per_minute(5);
    ok.scope = Some(busbar_contract::records::ScopeRef::of("pool", "pool1"));
    cfg.groups.insert("team".to_string(), group(None, vec![ok]));
    validate(&cfg).expect("a pool qualifier naming a real pool must pass");

    let mut cfg = cost_cfg(&["m"]);
    cfg.groups.insert(
        "team".to_string(),
        group(None, vec![limit_requests_per_minute(0)]),
    );
    let errs = validate(&cfg).expect_err("a zero-amount limit must fail");
    assert!(
        errs.iter().any(|e| e.contains("groups.team")
            && e.contains("`requests` limit of 0")
            && e.contains("enabled:")),
        "expected the zero-amount limit error with the freeze hint; got: {errs:?}"
    );

    let mut cfg = cost_cfg(&["m"]);
    cfg.groups.insert(
        "acme".to_string(),
        group(None, vec![limit_requests_per_minute(10_000)]),
    );
    cfg.groups.insert(
        "growth".to_string(),
        group(Some("acme"), vec![limit_requests_per_minute(2_000)]),
    );
    cfg.groups.insert(
        "bob".to_string(),
        group(Some("growth"), vec![limit_requests_per_minute(500)]),
    );
    assert!(
        validate(&cfg).is_ok(),
        "a valid nested groups tree must validate; got: {:?}",
        validate(&cfg)
    );
}

fn auth_with_binding(
    chain: &[&str],
    module: &str,
    role: &str,
    binding: config::RoleBindingCfg,
) -> config::AuthCfg {
    let mut auth = make_auth_chain(chain, busbar_kernel::auth::UpstreamCreds::Own);
    auth.role_bindings.insert(
        module.to_string(),
        std::collections::BTreeMap::from([(role.to_string(), binding)]),
    );
    auth
}

#[test]
fn test_validate_role_binding_module_must_be_in_a_chain() {
    let mut cfg = make_root_cfg(valid_providers());
    cfg.auth = Some(auth_with_binding(
        &["keys"],
        "test-idp-double",
        "platform",
        config::RoleBindingCfg::default(),
    ));
    let errs = validate(&cfg).expect_err("a binding under an inactive module must fail");
    assert!(
        errs.iter().any(
            |e| e.contains("role_bindings names module 'test-idp-double'")
                && e.contains("neither auth.chain nor auth.admin_auth")
                && e.contains("chain:")
        ),
        "expected the inactive-module error with the chain paste stub; got: {errs:?}"
    );

    let mut cfg = make_root_cfg(valid_providers());
    cfg.auth = Some(auth_with_binding(
        &["keys"],
        "keys",
        "platform",
        config::RoleBindingCfg::default(),
    ));
    assert!(
        validate(&cfg).is_ok(),
        "a binding under an active chain module must validate; got: {:?}",
        validate(&cfg)
    );
}

#[test]
fn test_validate_role_binding_group_must_exist() {
    let binding = config::RoleBindingCfg {
        group: Some("squad".to_string()),
        admin_scope: None,
        verbs: None,
        plane_grants: Default::default(),
        caller_credential_sets: Vec::new(),
    };
    let mut cfg = make_root_cfg(valid_providers());
    cfg.auth = Some(auth_with_binding(&["keys"], "keys", "dev", binding.clone()));
    let errs = validate(&cfg).expect_err("a binding to a nonexistent group must fail");
    let joined = errs.join("\n");
    assert!(
        joined.contains("role_bindings.keys.dev names group 'squad'")
            && joined.contains("Paste this under groups")
            && joined.contains("squad:"),
        "expected the missing-group error with the paste-ready stub; got: {joined}"
    );

    let mut cfg = make_root_cfg(valid_providers());
    cfg.auth = Some(auth_with_binding(&["keys"], "keys", "dev", binding));
    cfg.groups.insert(
        "squad".to_string(),
        group(None, vec![limit_requests_per_minute(100)]),
    );
    assert!(
        validate(&cfg).is_ok(),
        "a binding to an existing group must validate; got: {:?}",
        validate(&cfg)
    );
}

#[test]
fn test_validate_role_binding_reserved_role_name_rejected() {
    // The operator principal is the bound operator row's stated fact (OPERATOR-FROM-ADMITTED-AUTH):
    // the process binds it at start, as `main` does. The deployment below activates no operator
    // row (its chains are `keys` alone), and the principal id stays reserved.
    let mut cfg = make_root_cfg(valid_providers());
    busbar_kernel::preflight::install_operator(crate::root::auth_bindings::operator_binding());
    assert!(
        !config::operator_principal_id().is_empty(),
        "the linked operator row states its principal"
    );
    cfg.auth = Some(auth_with_binding(
        &["keys"],
        "keys",
        config::operator_principal_id(),
        config::RoleBindingCfg::default(),
    ));
    let reserved = |errs: &[String]| {
        errs.iter()
            .any(|e| e.contains("role_bindings.keys") && e.contains("reserved"))
    };
    assert!(
        validate(&cfg).err().is_some_and(|errs| reserved(&errs)),
        "the operator principal remains reserved without an active operator row: {:?}",
        validate(&cfg)
    );
}

/// `yaml` read as boot reads config.yaml (the linked grammar).
fn read_yaml(yaml: &str) -> Result<config::DeployCfg, Vec<String>> {
    crate::dist_root_install::install();
    crate::root::test_plugins::bind_operator();
    config::deploy_from_yaml_str(yaml, &crate::root::boot::axis_test_grammar())
        .map_err(|e| vec![e.to_string()])
}

/// `yaml` read and resolved against the fixture catalog's `acme` and the linked provider planes.
fn resolve_yaml(yaml: &str) -> Result<RootCfg, Vec<String>> {
    let deploy = read_yaml(yaml)?;
    let def: config::ProviderDef = busbar_contract::yaml::from_str(&format!(
        "protocol: {}\nbase_url: https://api.acme.example.com\nerror_map:\n  \"400\": client_error\n",
        proto_a()
    ))
    .unwrap();
    let defs = HashMap::from([("acme".to_string(), def)]);
    config::resolve_with_provider_planes(&deploy, &defs, &linked_provider_planes())
        .map(|resolved| resolved.config)
}

#[test]
fn test_validate_runs_on_resolved_root_cfg_clean_config() {
    // The mint path is the bound operator credential with its 1.6 settings, on the closed default
    // admin chain (`admin_auth: []` is refused at boot, ADMIN-API-1.6-ONE-MODEL §8.1.1).
    crate::dist_root_install::install();
    busbar_kernel::preflight::install_operator(crate::root::auth_bindings::operator_binding());
    let operator = format!(
        "identity-providers:\n  {op}:\n    module: {op}\n    settings: {{ sha256: {sha} }}\n",
        op = config::operator_provider(),
        sha = busbar_kernel::test_hooks::operator::SETTINGS_SHA256,
    );
    let zero_classes: String = llm_priced_classes()
        .into_iter()
        .filter(|class| !["input", "output"].contains(class))
        .map(|class| format!(", {class}: 0"))
        .collect();
    let yaml = operator
        + r#"
listen: "0.0.0.0:8080"
listen_insecure_transport: { accept: [plaintext], reason: "test fixture listener" }
auth:
  chain:
    - keys
  signing_key: { env: BUSBAR_SIGNING_KEY }
  role_bindings:
    keys:
      platform:
        allowed_pools: [main]
        group: eng
providers:
  acme:
    api_key: { env: ACME_API_KEY }
pools:
  models:
    claude:
      provider: acme
  main:
    members:
      - model: claude
  rate_card:
    claude: { units: { input: 3, output: 15"#
        + &zero_classes
        + r#" } }
  fees:
    per_request: 1
groups:
  eng:
    limits:
      - { requests: 500, per: minute }
store:
  module: memory
advanced:
  rate_sweep_interval: 256
"#;
    let cfg = resolve_yaml(&yaml).expect("the clean config must resolve");
    assert!(
        validate(&cfg).is_ok(),
        "the resolved clean config must validate; got: {:?}",
        validate(&cfg)
    );

    assert_eq!(
        cfg.plane_fees
            .values()
            .map(|fees| fees.per_request)
            .collect::<Vec<_>>(),
        [1],
        "the llm plane's per-request fee is held at the figure written"
    );
    let deploy = read_yaml(&yaml).expect("the clean config reads");
    assert_eq!(
        deploy
            .plane_rate_cards
            .values()
            .map(|card| card.keys().cloned().collect::<Vec<_>>())
            .collect::<Vec<_>>(),
        [["claude".to_string()]],
        "the llm plane's card is read, keyed by the config model name"
    );
    assert_eq!(
        deploy.plane_rate_cards.values().next().expect("the card")["claude"].units["output"]
            .nanos_per_unit(),
        15_000,
        "15 micro-units per output token, exactly"
    );
    assert!(cfg.groups.contains_key("eng"));
    assert_eq!(cfg.store.as_ref().unwrap().module, "memory");
}

/// GAP (NEEDS 925): the llm plane refuses a member naming no model of its block in the 1.5.5
/// sentence (plane-llm `pools_block::the_plane_refuses_what_core_refused`, "pool 'smart' references
/// unknown model 'nope'"); this case holds that the operator reads that sentence whole on the path
/// boot and `--validate` take (the plane prefixes its block's name).
#[test]
fn test_undefined_pool_member_is_refused_by_validate_in_1_5_5_words() {
    let yaml = r#"
listen: "0.0.0.0:8080"
providers: {}
pools:
  models: {}
  oracle-unused:
    members:
      - model: nope
store:
  module: memory
"#;
    let errs = match resolve_yaml(yaml) {
        Ok(cfg) => {
            validate(&cfg).expect_err("an undefined pool member must still refuse the config")
        }
        Err(errs) => errs,
    };
    assert!(
        errs.iter()
            .any(|e| e.contains("pool 'oracle-unused' references unknown model 'nope'")),
        "the 1.5.5 sentence must be the one the operator reads; got: {errs:?}"
    );
}

#[test]
fn test_validate_accepts_plugin_backed_secret_module_config() {
    let yaml = r#"
listen: "0.0.0.0:8080"
listen_insecure_transport: { accept: [plaintext], reason: "test fixture listener" }
auth:
  chain: [anonymous]
  role_bindings:
    anonymous:
      "*": { allowed_pools: [main] }
providers:
  acme:
    api_key: { module: acme-vault, settings: { path: "secret/data/acme#key" } }
pools:
  models:
    claude:
      provider: acme
  main:
    members:
      - model: claude
store:
  module: memory
"#;
    let cfg = resolve_yaml(yaml).expect("the vault-api_key config must resolve");
    assert_eq!(
        cfg.providers.get("acme").unwrap().api_key.source_module(),
        Some("acme-vault"),
        "the plugin-backed secret module survived resolution"
    );
    assert!(
        validate(&cfg).is_ok(),
        "a plugin-backed api_key module must pass the shared boot/--validate gate; got: {:?}",
        validate(&cfg)
    );
}

#[test]
fn test_validate_runs_on_resolved_root_cfg_collects_new_surface_faults() {
    let yaml = r#"
listen: "0.0.0.0:8080"
listen_insecure_transport: { accept: [plaintext], reason: "test fixture listener" }
auth:
  chain:
    - keys
  role_bindings:
    example-idp:
      platform:
        group: ghost-group
providers:
  acme:
    api_key: { env: ACME_API_KEY }
pools:
  models:
    claude:
      provider: acme
    haiku:
      provider: acme
  main:
    members:
      - model: claude
  rate_card:
    claude: { units: { input: 3, output: 15 } }
groups:
  frozen:
    limits:
      - { requests: 0, per: minute }
store:
  module: ""
advanced:
  rate_sweep_interval: 0
"#;
    let cfg =
        resolve_yaml(yaml).expect("the faulty config still RESOLVES (faults are validate-time)");
    let errs = validate(&cfg).expect_err("the resolved faulty config must fail validation");
    let joined = errs.join("\n");

    assert!(
        joined.contains("haiku:") && joined.contains("no rate entry"),
        "{joined}"
    );

    assert!(
        joined.contains("role_bindings names module 'example-idp'"),
        "{joined}"
    );
    assert!(
        joined.contains("role_bindings.example-idp.platform names group 'ghost-group'"),
        "{joined}"
    );

    assert!(joined.contains("groups.frozen"), "{joined}");

    assert!(
        joined.contains("store.module must be non-empty"),
        "{joined}"
    );
    assert!(
        !joined.contains("advanced.rate_sweep_interval"),
        "the removed key is ignored, not refused: {joined}"
    );

    // The fee is a whole number of minor units in the 1.6.0 block, so a negative one is refused
    // where it is read, before any of the faults above can be judged.
    let negative_fee = yaml.replace(
        "  rate_card:\n",
        "  fees:\n    per_request: -5\n  rate_card:\n",
    );
    let errs = resolve_yaml(&negative_fee).expect_err("a negative per_request fee is refused");
    assert!(
        errs.iter()
            .any(|e| e.contains("per_request") && e.contains("-5")),
        "{errs:?}"
    );
}

#[test]
fn test_pool_gate_ref_rejects_a_tap() {
    let mut cfg = hooks_doc(&["watcher"]).cfg();
    let mut tap = gate_hook("watcher-plugin", 150);
    tap.kind = config::HookKind::Tap;
    cfg.hooks.insert("watcher".to_string(), tap);
    let errs = validate(&cfg).expect_err("a pool referencing a tap in gates: must be rejected");
    assert!(
        errs.iter()
            .any(|e| e.contains("watcher") && e.contains("must be a gate")),
        "expected a wrong-kind-hook error naming the tap; got: {errs:?}"
    );
}

#[test]
fn test_pool_gate_ref_accepts_a_real_gate() {
    let mut cfg = hooks_doc(&["real-gate"]).cfg();
    cfg.hooks
        .insert("real-gate".to_string(), gate_hook("gate-plugin", 150));
    if let Err(errs) = validate(&cfg) {
        assert!(
            !errs.iter().any(|e| e.contains("must be a gate")),
            "a real gate reference must not be flagged wrong-kind; got: {errs:?}"
        );
    }
}

/// A provider's probe durations are core's; a member's attempt cap is core's group grammar; a
/// model's own attempt cap is the llm plane's (GAP, NEEDS 925: no plane-llm case holds the
/// over-horizon refusal; this case holds it on the path boot and `--validate` take).
#[test]
fn test_validate_refuses_per_lane_durations_past_the_runtime_horizon() {
    let mut providers = HashMap::new();
    let mut provider = make_provider(proto_a(), "https://api.example.com", "API_KEY");
    provider.health = Some(busbar_kernel::config::providers::HealthCfg {
        mode: busbar_kernel::config::providers::HealthMode::Active,
        interval_secs: Some(MAX_DURATION_SECS + 1),
        timeout_secs: Some(1u64 << 63),
    });
    providers.insert("myprovider".to_string(), provider);
    let mut cfg = make_root_cfg(providers);
    let errs = validate(&cfg).expect_err("over-horizon probe durations must fail validation");
    for needle in [
        "health.interval_secs (946080001) exceeds",
        "health.timeout_secs (9223372036854775808) exceeds",
    ] {
        assert!(
            errs.iter().any(|e| e.contains(needle)),
            "expected a named refusal containing {needle:?}; got: {errs:?}"
        );
    }

    let lanes = |model_ms: u64, member_ms: u64| {
        let mut model = make_model("myprovider", 1);
        model["attempt_timeout_ms"] = serde_json::json!(model_ms);
        let mut member = make_member("m");
        member["attempt_timeout_ms"] = serde_json::json!(member_ms);
        Doc::new()
            .provider("myprovider", proto_a(), "https://api.example.com")
            .model("m", model)
            .pool("p", make_pool(vec![member]))
    };
    // The model's cap is refused when its catalog resolves, before validation judges the pool
    // member's: each lane is judged on its own, the other at the boundary.
    for (model_ms, member_ms, needle) in [
        (
            u64::MAX,
            MAX_DURATION_MS,
            "BUSBAR-3105: model 'm' has attempt_timeout_ms: 18446744073709551615, above the maximum of 946080000000 ms",
        ),
        (
            MAX_DURATION_MS,
            MAX_DURATION_MS + 1,
            "BUSBAR-3105: pool 'p' member 'm' has attempt_timeout_ms: 946080000001, above the maximum of 946080000000 ms",
        ),
    ] {
        let errs = lanes(model_ms, member_ms)
            .refusals()
            .expect_err("over-horizon per-lane durations must fail validation");
        assert!(
            errs.iter().any(|e| e.starts_with(needle)),
            "expected a named refusal containing {needle:?}; got: {errs:?}"
        );
    }

    let p = cfg.providers.get_mut("myprovider").expect("provider");
    p.health = Some(busbar_kernel::config::providers::HealthCfg {
        mode: busbar_kernel::config::providers::HealthMode::Active,
        interval_secs: Some(MAX_DURATION_SECS),
        timeout_secs: Some(MAX_DURATION_SECS),
    });
    assert!(
        validate(&cfg).is_ok(),
        "the boundary values must not error: {:?}",
        validate(&cfg)
    );
    let boundary = lanes(MAX_DURATION_MS, MAX_DURATION_MS);
    assert!(
        boundary.refusals().is_ok(),
        "the boundary values must not error: {:?}",
        boundary.refusals()
    );
}

#[test]
fn an_empty_error_map_is_valid_and_an_unknown_class_word_is_not() {
    crate::dist_root_install::install();
    crate::root::test_plugins::bind_operator();
    let cfg_with = |error_map: HashMap<String, String>| {
        let mut p = make_provider(proto_a(), "https://api.example.com", "API_KEY");
        p.error_map = error_map;
        let mut providers = HashMap::new();
        providers.insert("p".to_string(), p);
        make_root_cfg(providers)
    };
    assert!(
        validate(&cfg_with(HashMap::new())).is_ok(),
        "an empty error_map relies on the HTTP status and is valid"
    );
    // KA-F34 (D62): the class word is judged at resolve, for a provider a model reaches.
    let errs = Doc::new()
        .provider_mapping(
            "p",
            proto_a(),
            "https://api.example.com",
            ("1234", "not_a_status_class"),
        )
        .model("m", make_model("p", 10))
        .read()
        .err()
        .expect("an unknown class word is refused");
    assert!(errs.join(" | ").contains("invalid StatusClass"), "{errs:?}");
}

/// UPSTREAMS-DECLARED r3 §2.4: a provider's base_url the operator wrote owns its private reach (a
/// catalog's base_url needs the operator's `allow_private: true`); no global advisory is emitted.
#[test]
fn configured_provider_private_origins_do_not_emit_the_retired_global_allowlist_advisory() {
    use tracing_subscriber::layer::SubscriberExt as _;
    for base_url in [
        "http://127.0.0.1:11434",
        "http://10.1.2.3/",
        "http://localhost:8080/v1",
        "http://[::1]:8080",
    ] {
        let mut providers = HashMap::new();
        providers.insert(
            "local".to_string(),
            make_provider(proto_a(), base_url, "API_KEY"),
        );
        let mut cfg = make_root_cfg(providers);
        cfg.guard.block_private_addresses = true;
        let cap = WarnCapture::default();
        let subscriber = tracing_subscriber::registry().with(cap.clone());
        let result = tracing::subscriber::with_default(subscriber, || validate(&cfg));
        assert!(
            result.is_ok(),
            "provider route remains valid: {base_url}: {result:?}"
        );
        assert!(
            cap.messages().iter().all(|m| !m.contains("BUSBAR-3025")),
            "an operator-written provider origin owns its private reach: {base_url}: {:?}",
            cap.messages()
        );
    }
}

fn base_url_verdict(base: &str) -> Result<(), Vec<String>> {
    let mut providers = HashMap::new();
    providers.insert("p".to_string(), make_provider(proto_b(), base, "API_KEY"));
    validate(&make_root_cfg(providers))
}

#[test]
fn test_http_container_name_base_url_is_rejected() {
    for base in [
        "http://example:11434",
        "http://example",
        "http://example-server:8000/v1",
        "http://host.docker.internal:11434",
        "http://localhost.example.com:11434",
        "http://notlocalhost:11434",
    ] {
        let errs = base_url_verdict(base).expect_err(&format!(
            "'{base}' names no private literal and must be refused"
        ));
        assert!(
            errs.iter()
                .any(|e| e.contains("must use a secure connection for a public host")),
            "'{base}': expected the https-for-public-host diagnostic; got: {errs:?}"
        );
    }

    assert!(base_url_verdict("https://example:11434").is_ok());
}

#[test]
fn test_http_localhost_subdomain_base_url_is_accepted() {
    for base in [
        "http://localhost:11434",
        "http://example.localhost:11434",
        "http://api.example.localhost/v1",
        "http://LOCALHOST:11434",
        "http://Example.LocalHost:11434",
    ] {
        assert!(
            base_url_verdict(base).is_ok(),
            "'{base}' is a localhost name and may use http; got: {:?}",
            base_url_verdict(base)
        );
    }
}

#[test]
fn an_env_placeholder_base_url_skips_the_scheme_check_under_validate_only() {
    let unset = vec!["EXAMPLE_BASE".to_string()];
    let with_unset = |base: &str| {
        let mut providers = HashMap::new();
        providers.insert("p".to_string(), make_provider(proto_b(), base, "API_KEY"));
        validate_with_unset(&make_root_cfg(providers), &unset)
    };

    assert!(
        with_unset("EXAMPLE_BASE").is_ok(),
        "an unset-var placeholder skips the scheme check: {:?}",
        with_unset("EXAMPLE_BASE")
    );

    assert!(base_url_verdict("EXAMPLE_BASE").is_err());

    assert!(with_unset("http://EXAMPLE_BASE.example.com").is_err());
    assert!(with_unset("http://api.example.com").is_err());
}

#[derive(Clone, Default)]
struct WarnCapture(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl WarnCapture {
    fn messages(&self) -> Vec<String> {
        self.0.lock().expect("warning log lock").clone()
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WarnCapture {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if *event.metadata().level() != tracing::Level::WARN {
            return;
        }
        #[derive(Default)]
        struct Fields {
            message: String,
            diag: String,
            context: String,
        }
        impl tracing::field::Visit for Fields {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                match field.name() {
                    "message" => self.message = format!("{value:?}"),
                    "diag" => self.diag = format!("{value:?}"),
                    _ => self
                        .context
                        .push_str(&format!(" {}={value:?}", field.name())),
                }
            }
            fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                match field.name() {
                    "message" => self.message = value.into(),
                    "diag" => self.diag = value.into(),
                    _ => self
                        .context
                        .push_str(&format!(" {}={value:?}", field.name())),
                }
            }
        }
        let mut fields = Fields::default();
        event.record(&mut fields);
        fields.message.push_str(&fields.context);
        if !fields.diag.is_empty() {
            fields.message.push_str(&format!(" diag={}", fields.diag));
        }
        self.0
            .lock()
            .expect("warning log lock")
            .push(fields.message);
    }
}

#[test]
fn deferred_oauth_credential_does_not_hide_invalid_endpoint_settings() {
    const MISSING: &str = "BUSBAR_C6_DEFERRED_CREDENTIAL_ABSENT";
    assert!(std::env::var_os(MISSING).is_none());
    for (token_url, expected) in [
        (None, Some("no `token_url`")),
        (
            Some("http://login.example.com/token"),
            Some("must use https"),
        ),
        (
            Some("foreign://login.example.com/token"),
            Some("must use http or https"),
        ),
        (Some("https://unreachable.invalid/token"), None),
    ] {
        let mut provider = make_provider(proto_b(), "https://api.example.com", MISSING);
        provider.auth = Some(busbar_contract::yaml::from_str(include_str!("../../../../busbar-kernel/src/config_validate/tests/fixtures/client_credentials_style.yaml")).unwrap());
        provider.token_url = token_url.map(str::to_owned);
        let cfg = make_root_cfg(HashMap::from([("deferred".into(), provider)]));
        let result = validate_with_unset(&cfg, &[MISSING.into()]);
        if let Some(expected) = expected {
            let errors =
                result.expect_err("concrete settings are checked while the secret is deferred");
            assert!(errors.iter().any(|e| e.contains(expected)), "{errors:?}");
            assert!(
                !errors.iter().any(|e| e.contains("credential (from")),
                "the secret itself stays deferred: {errors:?}"
            );
        } else {
            assert!(
                result.is_ok(),
                "valid settings need no fabricated credential: {result:?}"
            );
        }
    }
}

/// docs/configuration.md, the providers `auth` row: a word no admitted auth plugin implements is refused
/// with the published text, at `--validate`, whatever the provider's credential.
#[test]
fn an_auth_word_no_admitted_plugin_implements_is_refused() {
    const MISSING: &str = "BUSBAR_AUTH_WORD_CREDENTIAL_ABSENT";
    for word in ["signoff-style", "no-such-style"] {
        let mut provider = make_provider(proto_b(), "https://api.example.com", MISSING);
        provider.auth = Some(config::ProviderAuth::named(word));
        let cfg = make_root_cfg(HashMap::from([("p".into(), provider)]));
        let errors = validate_with_unset(&cfg, &[MISSING.into()])
            .expect_err("an unowned auth word must be refused");
        let published = format!(
            "no admitted auth plugin implements the outbound style `{word}`; write `module:`"
        );
        assert!(errors.iter().any(|e| e.contains(&published)), "{errors:?}");
    }
}

// Host fixtures obtain references from the admitted source grammar, without naming a backend.
pub(crate) fn source_fill(value: impl AsRef<str>) -> config::SecretRef {
    source_role(
        busbar_contract::plugin_settings::sugar_words::SUGAR_ROLE_FILL,
        value,
    )
}
pub(crate) fn source_path(value: impl AsRef<str>) -> config::SecretRef {
    source_role(
        busbar_contract::plugin_settings::sugar_words::SUGAR_ROLE_PATH,
        value,
    )
}
fn source_role(role: &str, value: impl AsRef<str>) -> config::SecretRef {
    crate::dist_root_install::install();
    crate::root::native_secrets::linked_for_tests()
        .sugars()
        .reference_for_role(role, value.as_ref())
        .expect("the admitted source declares the fixture's role")
}

/// A pool whose two members speak two shipped dialects: the semantic pass advises once per pass.
fn heterogeneous_pool_cfg() -> RootCfg {
    Doc::new()
        .provider("pa", proto_a(), "https://api.example.com")
        .provider("pb", proto_b(), "https://api-b.example.com")
        .model("ma", make_model("pa", 10))
        .model("mb", make_model("pb", 10))
        .pool(
            "mixed",
            make_pool(vec![make_member("ma"), make_member("mb")]),
        )
        .cfg()
}

/// Runs `f` under a WARN capture and returns its result with the heterogeneous-pool lines.
fn heterogeneous_warnings<T>(f: impl FnOnce() -> T) -> (T, usize) {
    use tracing_subscriber::layer::SubscriberExt as _;
    let cap = WarnCapture::default();
    let subscriber = tracing_subscriber::registry().with(cap.clone());
    let out = tracing::subscriber::with_default(subscriber, f);
    let lines = cap
        .messages()
        .into_iter()
        .filter(|m| m.contains("heterogeneous pool"))
        .count();
    (out, lines)
}

fn boot_admission_check(cfg: &RootCfg) -> Result<(), Refusal> {
    let plugins = config::PluginsCfg::default();
    check(
        cfg,
        Check {
            plugins: &plugins,
            unset_env_vars: &[],
            root: &no_root_rules,
            fetch: None,
            resolve_builtins: false,
            secret_axis: busbar_kernel::config::secret::live_axis(),
        },
    )
    .map(|_| ())
}

#[test]
fn boot_narration_is_once_and_admission_outside_boot_still_narrates() {
    let cfg = heterogeneous_pool_cfg();
    assert!(
        validate(&cfg).is_ok(),
        "the heterogeneous fixture is a valid config: {:?}",
        validate(&cfg)
    );

    // (a) reload, admin apply and --validate: admission outside any boot scope narrates once.
    let (outside, lines) = heterogeneous_warnings(|| boot_admission_check(&cfg));
    assert_eq!(lines, 1, "admission outside the boot scope advises once");

    // (a') the boot build: same verdict, no second copy.
    let (inside, lines) = heterogeneous_warnings(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("current-thread runtime")
            .block_on(after_boot_advice(async { boot_admission_check(&cfg) }))
    });
    assert_eq!(lines, 0, "admission inside the boot scope stays silent");
    assert_eq!(
        inside.err(),
        outside.err(),
        "the boot scope mutes narration, never the verdict"
    );
}

/// The explicit plaintext acceptance the root-listener fixtures write (#359 SEC-L1).
fn fixture_plaintext() -> busbar_kernel::config::min3::InsecureTransport {
    use busbar_plugin_sdk::host_side::caller::Accept;
    busbar_kernel::config::min3::InsecureTransport {
        accept: Accept(Accept::PLAINTEXT),
        reason: "test fixture listener".into(),
    }
}

/// A configuration read from `tail` (YAML) as an operator's config.yaml, resolved (#359 SEC-L1 fixtures).
fn listener_doc(tail: &str) -> Result<RootCfg, Vec<String>> {
    let text = format!("providers: {{}}\nauth: {{ chain: [], admin_auth: [] }}\n{tail}");
    let deploy =
        busbar_kernel::config::deploy_from_yaml_str(&text, &crate::root::boot::axis_test_grammar())
            .map_err(|e| vec![e.to_string()])?;
    busbar_kernel::config::resolve(&deploy, &Default::default())
}

/// Every refusal of `tail`: its read, its resolve and the validation pass.
fn listener_refusals(tail: &str) -> Vec<String> {
    match listener_doc(tail) {
        Ok(cfg) => validate(&cfg).err().unwrap_or_default(),
        Err(errors) => errors,
    }
}

const LISTENER_TLS: &str = "{ cert: { module: source, settings: { id: cert } }, key: { module: source, settings: { id: key } } }";

/// #359 SEC-L1 (owner ruling L1 "Refuse, give remedy"): a root listener without TLS refuses to boot unless its
/// explicit, audited acceptance is written beside it. Only a listener bound solely to loopback is exempt (UD-22: the default admin
/// listener), the refusal is coded and carries the one-line remedy, and only `plaintext` with a real
/// reason is an acceptance.
#[test]
fn a_root_listener_without_tls_refuses_unless_its_plaintext_acceptance_is_written() {
    let refused = |errors: &[String], key: &str| {
        let setting = key.trim_end_matches("_insecure_transport");
        errors.iter().any(|error| {
            error.contains("BUSBAR-3172")
                && error.contains(&format!("`{setting}` "))
                && error.contains(&format!("{key}: {{ accept: [plaintext], reason:"))
        })
    };

    // Neither TLS nor an acceptance: the default data listener (0.0.0.0) refuses with its remedy; the default admin listener is bound to loopback only, which needs no acceptance (UD-22, docs BUSBAR-3172).
    let errors = listener_refusals("");
    assert!(
        refused(&errors, "listen_insecure_transport"),
        "a plaintext data listener refuses with its remedy: {errors:?}"
    );
    assert!(
        !refused(&errors, "admin_listen_insecure_transport"),
        "the default loopback admin listener needs no acceptance: {errors:?}"
    );
    let errors = listener_refusals("admin_listen: 0.0.0.0:9090\nadmin_require_mtls: false\n");
    assert!(
        refused(&errors, "admin_listen_insecure_transport"),
        "a token-only exposed admin listener still needs its plaintext acceptance: {errors:?}"
    );

    // Both acceptances written with a real reason: no listener refusal.
    let accepted = "listen_insecure_transport: { accept: [plaintext], reason: \"lab bench, CHG-7\" }\n\
                    admin_listen_insecure_transport: { accept: plaintext, reason: \"loopback only\" }\n";
    let errors = listener_refusals(accepted);
    assert!(
        !errors
            .iter()
            .any(|error| error.contains("BUSBAR-3172") || error.contains("BUSBAR-3163")),
        "explicit acceptances boot: {errors:?}"
    );

    // TLS on one listener, the acceptance on the other.
    let errors = listener_refusals(&format!(
        "tls: {LISTENER_TLS}\nadmin_listen_insecure_transport: {{ accept: [plaintext], reason: \"local admin\" }}\n"
    ));
    assert!(
        !errors.iter().any(|error| error.contains("BUSBAR-3172")),
        "a listener with TLS needs no acceptance: {errors:?}"
    );

    // A malformed acceptance is refused by name: no reason, the placeholder reason, unverified_tls.
    for (tail, key) in [
        (
            "listen_insecure_transport: { accept: [plaintext] }\n",
            "listen_insecure_transport.reason",
        ),
        (
            "listen_insecure_transport: { accept: [plaintext], reason: \"<why>\" }\n",
            "listen_insecure_transport.reason",
        ),
        (
            "admin_listen_insecure_transport: { accept: [unverified_tls], reason: \"r\" }\n",
            "admin_listen_insecure_transport.accept",
        ),
    ] {
        let errors = listener_refusals(tail);
        assert!(
            errors
                .iter()
                .any(|error| error.contains("BUSBAR-3163") && error.contains(key)),
            "{tail}: refused naming {key}: {errors:?}"
        );
    }

    // TLS and an acceptance written together in the file contradict each other.
    let errors = listener_refusals(&format!(
        "tls: {LISTENER_TLS}\nlisten_insecure_transport: {{ accept: [plaintext], reason: \"r\" }}\n"
    ));
    assert!(
        errors.iter().any(|error| error.contains("BUSBAR-3172")
            && error.contains("`listen_insecure_transport` is written beside `tls`")),
        "TLS beside an acceptance is refused as contradictory: {errors:?}"
    );
}

/// #359 SEC-L1: the acceptance is file-only. An overlay body that carries it is refused, and an overlay that
/// SETS TLS wins: the file's acceptance is inert (named for the boot's removable warning), never a refusal.
#[test]
fn a_listener_acceptance_is_file_only_and_an_overlay_tls_makes_it_inert() {
    let overlay = busbar_contract::yaml::from_str::<busbar_kernel::config::overlay::RootSettings>(
        "listen_insecure_transport: { accept: [plaintext], reason: \"r\" }\n",
    );
    assert!(
        overlay.is_err(),
        "an overlay body carrying the acceptance is refused"
    );

    let text = "providers: {}\nauth: { chain: [], admin_auth: [] }\n\
         listen_insecure_transport: { accept: [plaintext], reason: \"until the cert lands\" }\n\
         admin_listen_insecure_transport: { accept: [plaintext], reason: \"loopback only\" }\n"
        .to_string();
    let grammar = crate::root::boot::axis_test_grammar();
    let mut deploy =
        busbar_kernel::config::deploy_from_yaml_str(&text, &grammar).expect("the file reads");
    let with_tls = busbar_kernel::config::deploy_from_yaml_str(
        &format!("providers: {{}}\ntls: {LISTENER_TLS}\n"),
        &grammar,
    )
    .expect("a TLS document reads");
    busbar_kernel::config::overlay::RootSettings {
        tls: with_tls.tls.clone(),
        ..Default::default()
    }
    .apply_to_deploy(&mut deploy);
    let cfg = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("an overlay TLS over a file acceptance resolves");
    assert_eq!(
        cfg.listener_acceptances.inert,
        ["listen_insecure_transport"],
        "the superseded file acceptance is named for the removable warning"
    );
    assert!(cfg.listener_acceptances.listen.is_none());
    assert!(cfg.listener_acceptances.admin_listen.is_some());
    let errors = validate(&cfg).err().unwrap_or_default();
    assert!(
        !errors.iter().any(|error| error.contains("BUSBAR-3172")),
        "an overlay TLS is never a boot refusal: {errors:?}"
    );
}

/// #358 (PRD-5: refuse rather than default open): a configuration with no `auth:` block is refused
/// with an explained, coded error that names both ways forward. Only the explicit
/// `auth: { chain: [anonymous] }` serves callers with no credential, and it does so deliberately.
#[test]
fn a_config_without_an_auth_block_refuses_rather_than_booting_an_open_relay() {
    let mut cfg = make_root_cfg(valid_providers());
    cfg.auth = None;
    let errors =
        validate(&cfg).expect_err("no `auth:` block must refuse, never boot an open relay (PRD-5)");
    let code = busbar_kernel::diagnostics::OPEN_RELAY_NO_AUTH
        .banner()
        .to_string();
    assert!(
        errors.iter().any(|error| error.contains(&code)
            && error.contains("no `auth:` block")
            && error.contains("chain: [keys]")
            && error.contains(busbar_kernel::config_validate::OPEN_RELAY_REMEDY)
            && error.contains("or configure a chain")),
        "the refusal is coded and gives the one-line remedy: the explicit anonymous chain or a \
         configured chain: {errors:?}"
    );

    cfg.auth = Some(make_auth_chain(
        &["anonymous"],
        busbar_kernel::auth::UpstreamCreds::Own,
    ));
    let explicit = validate(&cfg);
    assert!(
        explicit
            .as_ref()
            .err()
            .is_none_or(|errors| !errors.iter().any(|error| error.contains(&code))),
        "an explicit `chain: [anonymous]` is the operator's deliberate open posture, not a no-auth \
         refusal: {explicit:?}"
    );
}

/// docs/diagnostics.json BUSBAR-3125: a provider credential its auth image cannot use (here a
/// service-account key whose `client_email` is blank, refused when the binding opens) is refused at
/// `--validate` as exactly one BUSBAR-3125 line, naming the provider, the style, the reference and the
/// image's reason.
#[test]
fn an_unusable_provider_credential_is_refused_as_busbar_3125() {
    const KEY: &str = "BUSBAR_3125_UNUSABLE_SERVICE_ACCOUNT_KEY";
    std::env::set_var(
        KEY,
        r#"{"client_email":"","private_key":"not-a-key","token_uri":"https://oauth2.googleapis.com/token"}"#,
    );
    let mut provider = make_provider(proto_b(), "https://api.example.com", KEY);
    provider.auth = Some(config::ProviderAuth::named("jwt-bearer"));
    let cfg = make_root_cfg(HashMap::from([("sa".into(), provider)]));
    let result = validate(&cfg);
    std::env::remove_var(KEY);
    let errors = result.expect_err("an unusable service-account key is refused");
    let coded: Vec<&String> = errors
        .iter()
        .filter(|e| e.contains("BUSBAR-3125"))
        .collect();
    assert_eq!(
        coded.len(),
        1,
        "exactly one BUSBAR-3125 refusal: {errors:?}"
    );
    let refusal = coded[0];
    assert!(
        refusal.starts_with("BUSBAR-3125: provider 'sa' jwt-bearer credential (from "),
        "{refusal}"
    );
    assert!(
        refusal.ends_with(
            ") is invalid: the service-account JSON names no client_email. See \
             https://getbusbar.com/docs/1.6/errors/BUSBAR-3125"
        ),
        "{refusal}"
    );
}
