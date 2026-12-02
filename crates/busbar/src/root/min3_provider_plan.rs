// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Owned candidate provider/auth preparation, before any auth instance is opened.

use std::collections::{BTreeMap, BTreeSet};

use busbar_contract::json::{
    self, JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Value,
};
use busbar_kernel::auth_bindings::{
    self, CredentialFrom, OperatorAuth, ProviderBindings, ProviderView,
};
use busbar_kernel::config::RootCfg;
use busbar_kernel::plane_driver::port_egress::SeatMemberSet;
use busbar_kernel::plane_driver::provider_catalog::{
    CatalogMemberSet, CatalogPlan, ProviderAuthSelection, ProviderCatalogs, ProviderPlane,
};
use busbar_kernel::upstreams::ConfiguredUpstreams;
use busbar_plugin_sdk::types::KindCode;

use super::boot::images::FileImages;
use super::min3_boot::Configured;
use super::min3_outbound_auth::AdmittedStyle;
use super::min3_provider_catalog::{self, Allocations, StagedCatalog};

pub(crate) struct Plan {
    pub(crate) bindings: ProviderBindings,
    pub(crate) styles: BTreeMap<Box<str>, AdmittedStyle>,
    /// Replace the configured Auth rows with this complete set before reserving instances.
    pub(crate) auth: Vec<Configured>,
    pub(crate) groups: BTreeMap<String, BTreeMap<String, CatalogMemberSet>>,
}

impl Plan {
    pub(crate) fn stage(
        &self,
        cfg: &RootCfg,
        plan: &CatalogPlan,
        allocations: &Allocations,
        registered: &SeatMemberSet,
        definitions: &ConfiguredUpstreams,
    ) -> Result<StagedCatalog, String> {
        min3_provider_catalog::prepare(
            cfg,
            plan,
            allocations,
            registered,
            definitions,
            &self.bindings,
            &self.styles,
        )
    }
}

/// Same admitted image identity and signed alias used by native plane instance construction.
pub(crate) fn descriptors(files: &FileImages) -> Result<Vec<ProviderPlane>, String> {
    let withheld = withheld_from_callers(files)?;
    let mut out = Vec::new();
    let mut names = BTreeSet::new();
    for (identity, alias) in &files.aliases {
        let described = files
            .images
            .described(identity)
            .ok_or("candidate image description is missing")?;
        if described.kind != KindCode::Plane {
            continue;
        }
        let instance = if alias.is_empty() { identity } else { alias };
        if !names.insert(instance) {
            return Err("candidate plane aliases collide".into());
        }
        // CALLER-KEY B6 (AB1): the caller-credential grant kind is core's. A plane image stating it among the words its
        // describe can make a scope kind of (a walk kind, a route's resource kind, a checked kind: the ONE reading the
        // kind declaration takes, `port_routes::described_kinds`) is refused here, where every door reads every
        // plane's describe, whether or not the plane serves providers.
        if let Some(describe) = described.plane_describe() {
            use busbar_kernel::auth::route_record::wire::AdmissionItem;
            let admissions: Vec<AdmissionItem<'_>> = describe
                .route_admissions
                .iter()
                .map(|admission| AdmissionItem {
                    route: admission.route,
                    scope: admission.scope,
                    money: admission.money,
                    callers: admission.callers,
                    walk_kind: &admission.walk_kind,
                })
                .collect();
            let stated = busbar_kernel::plane_driver::port_routes::described_kinds(
                &describe.routes,
                &admissions,
                &describe.checked_kinds,
            );
            let kinds: Vec<&str> = stated.iter().map(|kind| &**kind).collect();
            if let Some(refusal) =
                auth_bindings::caller_source::reserved_kind_refusal(identity, &kinds)
            {
                return Err(refusal);
            }
        }
        let Some(schema) = described
            .paths(busbar_plugin_sdk::plane::tag::D_PROVIDER_SCHEMA)
            .next()
        else {
            continue;
        };
        // CALLER-KEY rule 1, B4: the head fields a caller may present its own upstream key on, per protocol word. A
        // field core withholds from every plane for Busbar's or a proxy's own credential is a fault of the image,
        // refused here, where every door reads a plane's describe, never left to a choice at assembly.
        let caller_carriers = described
            .plane_describe()
            .map(|describe| describe.caller_carriers)
            .unwrap_or_default();
        if let Some(refusal) =
            auth_bindings::caller_source::describe_refusal(instance, &caller_carriers, &withheld)
        {
            return Err(refusal);
        }
        out.push(ProviderPlane {
            instance: instance.clone(),
            image: identity.clone(),
            protocols: described
                .paths(busbar_plugin_sdk::plane::tag::D_PROVIDER_PROTOCOL)
                .map(str::to_owned)
                .collect(),
            schema: schema.to_owned(),
            member_paths: described.member_paths().map(str::to_owned).collect(),
            group_paths: described
                .paths(busbar_plugin_sdk::plane::tag::D_GROUP_PATH)
                .map(str::to_owned)
                .collect(),
            // The words the start stage read off this plane's row (its `noun.*` slots).
            words: busbar_kernel::plane_driver::registry::words_of(instance),
            want_keys: described
                .plane_describe()
                .map(|describe| {
                    describe
                        .want_keys
                        .iter()
                        .map(|key| key.to_string())
                        .collect()
                })
                .unwrap_or_default(),
            settings_schema: described.schema.as_deref().map(str::to_owned),
            caller_carriers,
        });
    }
    Ok(out)
}

/// XADMIN-TOKEN (2A-sec ruling 25 Nov 07:05): the credential fields withheld from callers at this apply, decided once
/// here, where every door reads every image's describe: each admitted auth image's D_CARRIER items, as its adapter
/// decodes them (`Described::auth_stated`), and the header this build states the operator credential was retired from
/// (`units_admin::retired_header`). Core names neither.
///
/// # Errors
/// Fail closed, the build does not start: the build states no retired operator header, or an admitted auth image's
/// carriers cannot be read.
fn withheld_from_callers(
    files: &FileImages,
) -> Result<auth_bindings::caller_source::WithheldFromCallers, String> {
    let mut stated = Vec::new();
    for (identity, _) in &files.aliases {
        let Some(described) = files
            .images
            .described(identity)
            .filter(|described| described.kind == KindCode::Auth)
        else {
            continue;
        };
        let carriers = described.auth_stated().ok_or_else(|| {
            format!("auth image `{identity}` states credential carriers core cannot read")
        })?;
        stated.push(carriers.carriers);
    }
    auth_bindings::caller_source::WithheldFromCallers::stated(
        stated.iter().map(|carriers| &**carriers),
        super::units_admin::retired_header(),
    )
}

/// Every admitted plane image's `D_PROTOCOL_AUTH` items, by identity: per protocol word the outbound binding
/// `{style, settings}` a keyed provider entry speaking it takes when it states no `auth:`. The three texts are
/// read as stated and never interpreted (D-CORE-KNOWS-KINDS); an item that is not three texts, whose settings
/// are not one JSON object, or that states a word twice refuses the load naming the image.
pub(crate) fn protocol_auth(
    files: &FileImages,
) -> Result<Vec<(String, Vec<auth_bindings::ProtocolAuth>)>, String> {
    use busbar_plugin_sdk::records::{tag as rtag, Records};
    let mut out = Vec::new();
    for (identity, _) in &files.aliases {
        let Some(described) = files.images.described(identity) else {
            continue;
        };
        if described.kind != KindCode::Plane {
            continue;
        }
        let mut stated: Vec<auth_bindings::ProtocolAuth> = Vec::new();
        for (tag, body) in &described.items {
            if *tag != busbar_plugin_sdk::plane::tag::D_PROTOCOL_AUTH {
                continue;
            }
            let mut nested = Records::new(body);
            let mut text = || match nested.next() {
                Some(Ok(rec)) if rec.tag == rtag::TEXT => rec.text().ok(),
                _ => None,
            };
            let one = match (text(), text(), text()) {
                (Some(word), Some(style), Some(settings))
                    if !word.is_empty()
                        && !style.is_empty()
                        && json::parse_value(settings.as_bytes())
                            .is_ok_and(|value| value.as_object().is_some()) =>
                {
                    auth_bindings::ProtocolAuth {
                        word: word.into(),
                        style: style.into(),
                        settings: busbar_contract::config::outbound_styles::Settings::Stated(
                            settings.into(),
                        ),
                    }
                }
                _ => {
                    return Err(format!(
                        "plane image {identity}: a D_PROTOCOL_AUTH item is not a protocol word, a style word and \
                         a JSON settings object"
                    ))
                }
            };
            if nested.next().is_some() || stated.iter().any(|s| s.word == one.word) {
                return Err(format!(
                    "plane image {identity}: its D_PROTOCOL_AUTH items state the protocol `{}` more than once \
                     or with more than three texts",
                    one.word
                ));
            }
            stated.push(one);
        }
        out.push((identity.clone(), stated));
    }
    Ok(out)
}

struct Operator {
    name: String,
    identity: String,
    config: Value,
}

/// The refusal for an identity provider whose module no admitted auth image answers: with plugins
/// off it is the kernel preflight's v1.5.5 text (BOOT-133), else the admission refusal, with the
/// start scan's own line for the archive it refused when one answers to the module.
fn unadmitted_auth_refusal(plugins_enabled: bool, dir: &str, name: &str, module: &str) -> String {
    if plugins_enabled {
        return crate::root::boot::not_admitted_line("auth", module.trim()).map_or_else(
            || "configured auth image is not admitted".into(),
            |line| {
                format!("configured auth image is not admitted (identity-providers.{name}):\n  - {line}")
            },
        );
    }
    busbar_kernel::preflight::identity_providers_need_plugins(&[(name, module.trim())], dir)
}

pub(crate) fn capture(
    files: &FileImages,
    cfg: &RootCfg,
    catalogs: &ProviderCatalogs,
) -> Result<Plan, String> {
    let descriptors = descriptors(files)?;
    // CALLER-KEY (INTERFACE-MOVE row 15 (b)): EVERY caller carrier a plane declares, chosen or not, is a
    // credential carrier: never lent to a plane, so never in the head the plane or the upstream receives.
    // Only the chosen one's value is read, at the one resolution point.
    busbar_kernel::plane_driver::port::declare_carriers(
        descriptors
            .iter()
            .flat_map(|plane| &plane.caller_carriers)
            .map(|declared| &*declared.carrier.field),
    );
    let mut selections = BTreeMap::new();
    for plan in catalogs.values() {
        if !descriptors
            .iter()
            .any(|one| one.instance == plan.instance && one.image == plan.image)
        {
            return Err("provider catalog does not belong to candidate image descriptions".into());
        }
        for target in plan.targets().values() {
            selection(&mut selections, &target.provider, &target.auth_selection)?;
        }
    }
    // A provider's acceptance is its connection's own (PV-2): the provider's data dials read it (its catalog
    // route's `accept`) whether or not an outbound binding toward a token endpoint does too. It is never the
    // acceptance of an identity-providers instance the provider's `auth` names: judged from the config alone,
    // before any instance is admitted.
    identity_provider_acceptance_refusal(&cfg.min3.insecure_transport, &selections, &|name| {
        cfg.identity_providers.contains_key(name)
    })?;
    let kernel_seal = busbar_kernel::seal::acquire();
    let seal = busbar_contract::caps::Grant::<busbar_contract::caps::Sign>::mint(&kernel_seal);
    let mut operators = Vec::new();
    for (name, provider) in &cfg.identity_providers {
        if !super::min3_auth::opens_instance(provider) {
            continue;
        }
        let identity = files.images.identity_of(&provider.module).ok_or_else(|| {
            // The configured `plugins:` block process start judged (RootCfg carries none).
            let started = crate::root::boot::start_plugins();
            unadmitted_auth_refusal(
                started.is_some_and(|plugins| plugins.enabled),
                &started.map_or_else(
                    || busbar_kernel::config::PluginsCfg::default().dir,
                    |plugins| plugins.dir.clone(),
                ),
                name,
                &provider.module,
            )
        })?;
        if files
            .images
            .described(&identity)
            .is_none_or(|one| one.kind != KindCode::Auth)
        {
            return Err("configured auth module is not an Auth image".into());
        }
        let encoded = provider
            .settings
            .encode()
            .map_err(|_| "auth settings cannot be encoded")?
            .into_exposed(&seal);
        let config = json::parse_value(&encoded).map_err(|_| "auth settings are not valid JSON")?;
        operators.push(Operator {
            name: name.clone(),
            identity,
            config,
        });
    }
    operators.sort_by(|a, b| a.name.cmp(&b.name));
    let operator_views: Vec<_> = operators
        .iter()
        .map(|one| OperatorAuth {
            name: &one.name,
            module: &one.identity,
            style: one.config.get("style").and_then(Value::as_str),
            settings_keys: one
                .config
                .get("settings")
                .and_then(|settings| settings.as_object())
                .map(|settings| settings.iter().map(|(key, _)| key).collect())
                .unwrap_or_default(),
        })
        .collect();
    let styles = files.images.outbound_styles();
    let mut providers = Vec::new();
    for (name, auth) in &selections {
        let provider = cfg
            .providers
            .get(name)
            .ok_or("catalog provider is missing from candidate config")?;
        let protocol = provider
            .table
            .get("protocol")
            .and_then(|protocol| protocol.as_str())
            .ok_or("catalog provider protocol is missing")?;
        let view = auth.as_view();
        // NEEDS 375(2): a catalog-styled binding takes the entry's keys its style's own D_STYLE_SCHEMA names.
        let keys = style_keys(files, &styles, &operator_views, view);
        let keys = keys.as_deref();
        providers.push(ProviderView {
            name,
            protocol,
            base_url: Some(&provider.base_url),
            auth: view,
            has_api_key: !provider.api_key.is_none(),
            token_url: forwarded(keys, "token_url", &provider.token_url),
            scope: forwarded(keys, "scope", &provider.scope),
            subject: forwarded(keys, "subject", &provider.subject),
        });
    }
    let members: Vec<_> = catalogs
        .values()
        .flat_map(CatalogPlan::auth_members)
        .collect();
    let rows = protocol_auth(files)?;
    let rows: Vec<(&str, Vec<auth_bindings::ProtocolAuth>)> = rows
        .iter()
        .map(|(id, one)| (id.as_str(), one.clone()))
        .collect();
    let provider_plan = auth_bindings::ProviderPlan {
        members: &members,
        providers: &providers,
        rows: &rows,
        styles: &styles,
        operator: &operator_views,
    };
    // CALLER-KEY: each Caller-source member's attempt (its carrier fixed at assembly) is bound to its own
    // keyless instance, opened below with the others: never the provider's keyed one. None without one. No two
    // instances, authored or implicit, may carry one name (B2): which one a member gets never depends on a race.
    let callers: BTreeSet<(&str, &str)> = catalogs
        .values()
        .flat_map(|plan| {
            plan.targets()
                .values()
                .filter(|target| target.caller_carrier.is_some())
                .map(move |target| (plan.instance.as_str(), target.member.as_str()))
        })
        .collect();
    let bindings = auth_bindings::caller_source::bind_with_callers(&provider_plan, &|member| {
        callers.contains(&(member.plane, member.member))
    })
    .map_err(|errors| errors.join("; "))?;
    let mut admitted = BTreeMap::new();
    let mut auth = Vec::new();
    for mut one in operators {
        if let Some(fills) = bindings.fills.get(one.name.as_str()) {
            fill_config(&mut one.config, fills)?;
        }
        if let Some(style) = one.config.get("style").and_then(Value::as_str) {
            admitted.insert(
                one.name.as_str().into(),
                AdmittedStyle {
                    flags: files.images.style_flags(&one.identity, style),
                },
            );
        }
        auth.push(Configured {
            kind: KindCode::Auth,
            identity: one.identity,
            limits: busbar_kernel::appbuild::instance_limits(cfg, "identity-providers", &one.name),
            private_reach: busbar_kernel::appbuild::instance_reach(
                cfg,
                "identity-providers",
                &one.name,
            ),
            name: one.name,
            config: json::to_vec(&one.config)
                .map_err(|_| "auth config cannot be encoded")?
                .into(),
        });
    }
    for implicit in &bindings.implicit {
        let credential = match &implicit.credential {
            CredentialFrom::ProviderApiKey(name) => {
                let provider = cfg
                    .providers
                    .get(name.as_ref())
                    .ok_or("implicit provider credential is absent")?;
                Some(
                    serde_json::to_string(&provider.api_key.authoring(&kernel_seal))
                        .map_err(|_| "provider reference cannot be encoded")?,
                )
            }
            CredentialFrom::None => None,
            CredentialFrom::UpstreamForm(_) => {
                return Err("provider plan contains a registration credential".into())
            }
        };
        admitted.insert(
            implicit.name.clone(),
            AdmittedStyle {
                flags: files.images.style_flags(&implicit.module, &implicit.style),
            },
        );
        auth.push(Configured {
            kind: KindCode::Auth,
            identity: implicit.module.to_string(),
            name: implicit.name.to_string(),
            config: implicit
                .config_json(credential.as_deref())
                .into_bytes()
                .into(),
            limits: implicit_limits(cfg, implicit),
            private_reach: Box::default(),
        });
    }
    Ok(Plan {
        bindings,
        styles: admitted,
        auth,
        groups: catalogs
            .iter()
            .map(|(name, plan)| (name.clone(), plan.member_sets().clone()))
            .collect(),
    })
}

/// BUSBAR-3163: `providers.<p>.insecure_transport` is refused when the provider's `auth` names an
/// `identity-providers:` instance (`is_instance`; an authored instance wins over a style word of the same name).
/// That instance dials the token endpoint and reads its own `insecure_transport`; the provider's would widen the
/// provider's data dials instead of the endpoint the operator meant.
fn identity_provider_acceptance_refusal(
    accepted: &busbar_kernel::config::min3::InsecureTransportMap,
    selections: &BTreeMap<String, ProviderAuthSelection>,
    is_instance: &dyn Fn(&str) -> bool,
) -> Result<(), String> {
    for (provider, auth) in selections {
        let ProviderAuthSelection::Instance(instance) = auth else {
            continue;
        };
        let key: (Box<str>, Box<str>) = (
            busbar_kernel::config::min3::PROVIDERS_SECTION.into(),
            provider.as_str().into(),
        );
        if is_instance(instance) && accepted.contains_key(&key) {
            return Err(format!(
                "BUSBAR-3163: providers.{provider}.insecure_transport is set, but the provider's auth names the \
                 identity-providers instance '{instance}', which dials the token endpoint and reads its own \
                 acceptance. Remove providers.{provider}.insecure_transport and write \
                 identity-providers.{instance}.insecure_transport instead"
            ));
        }
    }
    Ok(())
}

/// The limits an implicit binding opens with, at boot and at `--validate` alike. No config block names an
/// implicit binding: a catalog-styled `<p>-outbound` handed the provider's `token_url` takes the provider's own
/// `providers.<p>.insecure_transport` (loopback token endpoints only, judged at config load); every other one,
/// a `<p>-outbound` with no `token_url` included, opens with verified TLS only.
pub(crate) fn implicit_limits(
    cfg: &RootCfg,
    implicit: &busbar_kernel::auth_bindings::ImplicitInstance,
) -> busbar_plugin_sdk::host_side::caller::InstanceLimits {
    implicit.provider_acceptance.as_deref().map_or_else(
        busbar_plugin_sdk::host_side::caller::InstanceLimits::default,
        |provider| {
            busbar_kernel::appbuild::instance_limits(
                cfg,
                busbar_kernel::config::min3::PROVIDERS_SECTION,
                provider,
            )
        },
    )
}

/// NEEDS 375(2): the binding settings keys a provider's catalog style takes, read from the style's own
/// D_STYLE_SCHEMA (`properties`) in the admitted image that declares the style; core keeps no style table.
/// `None` = no catalog style, or the declaring image states no schema for it (the entry's keys go as 1.5.5
/// wrote them, and the image drops what it does not read). A schema that does not read as JSON takes no key.
fn style_keys(
    files: &FileImages,
    styles: &[(&str, Vec<&str>)],
    operators: &[OperatorAuth<'_>],
    auth: auth_bindings::ProviderAuth<'_>,
) -> Option<Vec<String>> {
    let word = match auth {
        auth_bindings::ProviderAuth::Style(word) => word,
        // A deployment `auth` naming no authored instance but a declared style word is that style.
        auth_bindings::ProviderAuth::Instance(word)
            if !operators.iter().any(|op| op.name == word)
                && styles.iter().any(|(_, words)| words.contains(&word)) =>
        {
            word
        }
        _ => return None,
    };
    let owner = busbar_contract::config::outbound_owner(styles, word).ok()?;
    files.images.style_schema(owner, word).map(schema_keys)
}

/// The property names of one D_STYLE_SCHEMA (its top-level `properties`); none when it does not read as JSON.
fn schema_keys(schema: &str) -> Vec<String> {
    json::parse_value(schema.as_bytes())
        .ok()
        .and_then(|schema| {
            schema
                .get("properties")
                .and_then(|p| p.as_object())
                .map(|properties| {
                    properties
                        .iter()
                        .map(|(key, _)| key.to_owned())
                        .collect::<Vec<_>>()
                })
        })
        .unwrap_or_default()
}

/// One forwarded entry key: its value when `keys` (the style's declared settings keys) names it, or when the
/// style states no schema.
fn forwarded<'v>(keys: Option<&[String]>, key: &str, value: &'v Option<String>) -> Option<&'v str> {
    value
        .as_deref()
        .filter(|_| keys.is_none_or(|keys| keys.iter().any(|k| k == key)))
}

fn selection(
    out: &mut BTreeMap<String, ProviderAuthSelection>,
    provider: &str,
    auth: &ProviderAuthSelection,
) -> Result<(), String> {
    if out.get(provider).is_some_and(|existing| existing != auth) {
        return Err("provider auth provenance differs between candidate catalogs".into());
    }
    out.insert(provider.to_owned(), auth.clone());
    Ok(())
}

fn fill_config(config: &mut Value, fills: &auth_bindings::Fills) -> Result<(), String> {
    let config = config
        .as_object_mut()
        .ok_or("outbound auth config must be an object")?;
    let settings = config.entry("settings").or_insert_with(Value::new_object);
    let settings = settings
        .as_object_mut()
        .ok_or("outbound auth settings must be an object")?;
    // Each fill value is canonical JSON text: it is filled as the value it spells, never as a string of it.
    for (key, value) in fills {
        settings.entry(key).or_insert_with(|| {
            json::parse_value(value.as_bytes()).unwrap_or_else(|_| Value::from(value.as_str()))
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusal_text_unadmitted_auth_module_with_plugins_off_is_the_v155_text() {
        let text = unadmitted_auth_refusal(false, "plugins", "corp-sso", "example-sso");
        assert_eq!(
            text,
            busbar_kernel::preflight::identity_providers_need_plugins(
                &[("corp-sso", "example-sso")],
                "plugins"
            )
        );
        assert!(text.starts_with(
            "identity-providers.corp-sso (module 'example-sso') require(s) the plugin subsystem, \
             but plugins.enabled is false (the default). With plugins off, a provider's \
             `module:` must be one of the built-ins: keys"
        ));
        assert!(text.contains("Set plugins.enabled: true and place the signed `kind: auth`"));
    }

    /// Boot refuses an empty chain on every plane, so no open-relay text may advise `chain: []`.
    #[test]
    fn refusal_text_open_relay_texts_name_the_anonymous_chain() {
        let remedy = busbar_kernel::config_validate::OPEN_RELAY_REMEDY;
        assert!(remedy.contains("auth: { chain: [anonymous] }"));
        assert!(remedy.contains("auth.role_bindings.anonymous"));
        assert!(!remedy.contains("chain: []"));
        let diagnostic = busbar_kernel::diagnostics::OPEN_RELAY_NO_AUTH;
        for text in [diagnostic.summary, diagnostic.action] {
            assert!(text.contains("auth: { chain: [anonymous] }"), "{text}");
            assert!(!text.contains("chain: []"), "{text}");
        }
        assert!(diagnostic.action.contains("auth.role_bindings.anonymous"));
    }

    #[test]
    fn refusal_text_unadmitted_auth_module_with_plugins_on_stays_the_admission_refusal() {
        assert_eq!(
            unadmitted_auth_refusal(true, "plugins", "corp-sso", "example-sso"),
            "configured auth image is not admitted"
        );
    }

    #[test]
    fn fills_preserve_operator_values_and_credential_reference() {
        let mut config = json::json!({"style":"bearer","credential":{"file":"key"},"settings":{"audience":"authored"}});
        fill_config(
            &mut config,
            &vec![
                ("audience".into(), r#""generated""#.into()),
                ("scope".into(), r#""scope-a""#.into()),
                ("families".into(), r#"[{"prefix":"sk-"}]"#.into()),
            ],
        )
        .unwrap();
        assert_eq!(config["settings"]["audience"], "authored");
        assert_eq!(config["settings"]["scope"], "scope-a");
        // A fill is the JSON value its text spells, never a string of that text.
        assert_eq!(
            config["settings"]["families"],
            json::json!([{"prefix":"sk-"}])
        );
        assert_eq!(config["credential"], json::json!({"file":"key"}));
    }

    #[test]
    fn fills_refuse_non_object_settings_without_echoing_values() {
        let mut config = json::json!({"settings":"private-value"});
        let error = fill_config(
            &mut config,
            &vec![("scope".into(), r#""private-fill""#.into())],
        )
        .unwrap_err();
        assert!(!error.contains("private"));
    }

    #[test]
    fn provider_provenance_is_not_reinterpreted_as_an_instance_name() {
        let mut selections = BTreeMap::new();
        selection(
            &mut selections,
            "p",
            &ProviderAuthSelection::Style("shared".into()),
        )
        .unwrap();
        assert!(selection(
            &mut selections,
            "p",
            &ProviderAuthSelection::Instance("shared".into())
        )
        .is_err());
    }

    /// NEEDS 375(2): a catalog-styled binding takes only the entry keys its style's own D_STYLE_SCHEMA names
    /// (a header style naming no `token_url` is never handed one); a style with no schema takes the entry's
    /// keys as 1.5.5 wrote them.
    #[test]
    fn style_settings_keys_come_from_the_style_schema() {
        let mut keys = schema_keys(
            r#"{"type":"object","properties":{"scope":{"type":"string"},"subject":{"type":"string"}}}"#,
        );
        keys.sort();
        assert_eq!(keys, vec!["scope".to_owned(), "subject".to_owned()]);
        let url = Some("https://idp.example/token".to_owned());
        let scope = Some("read".to_owned());
        assert_eq!(forwarded(Some(&keys), "token_url", &url), None);
        assert_eq!(forwarded(Some(&keys), "scope", &scope), Some("read"));
        assert_eq!(
            forwarded(None, "token_url", &url),
            Some("https://idp.example/token")
        );
        assert!(schema_keys("not json").is_empty());
        assert!(schema_keys(r#"{"type":"object"}"#).is_empty());
    }

    /// `providers.p` as config.yaml writes it with `extra` keys and `insecure_transport`, resolved against a
    /// catalog entry stating no `token_url`.
    fn accepting_provider(extra: &str) -> RootCfg {
        let grammar = busbar_kernel::config::Grammar::empty();
        let deploy = busbar_kernel::config::deploy_from_yaml_str(
            &format!(
                "providers:\n  p:\n    api_key: none\n{extra}    insecure_transport: \
                 {{ accept: plaintext, reason: \"lab\" }}\n"
            ),
            &grammar,
        )
        .unwrap_or_else(|e| panic!("the config parses: {e}"));
        let catalog = busbar_kernel::config::providers::catalog_from_str(
            "p:\n  protocol: openai\n  base_url: \"https://api.example.com\"\n",
            &grammar,
        )
        .expect("the catalog parses");
        busbar_kernel::config::resolve(&deploy, &catalog).expect("resolves")
    }

    /// PV2-SEC-IMPLICIT-ACCEPT: the limits the catalog-styled `<p>-outbound` login binding opens with. The
    /// provider's acceptance reaches it only toward the provider's own `token_url`, which config load judged
    /// loopback; with no `token_url` the style dials an endpoint no config states (jwt-bearer posts its signed
    /// assertion to the service-account JSON's `token_uri`), so the binding opens with verified TLS only.
    #[test]
    fn the_login_binding_opens_with_the_providers_acceptance_only_toward_a_loopback_token_url() {
        use busbar_plugin_sdk::host_side::caller::Accept;
        let login_accept = |cfg: &RootCfg| {
            let entry = cfg.providers.get("p").expect("the entry resolves");
            let providers = [ProviderView {
                name: "p",
                protocol: "openai",
                base_url: Some(&entry.base_url),
                auth: auth_bindings::ProviderAuth::Style("jwt-bearer"),
                has_api_key: true,
                token_url: entry.token_url.as_deref(),
                scope: None,
                subject: None,
            }];
            let members = [auth_bindings::MemberView {
                member: "m",
                plane: "llm",
                image: "llm",
                provider: "p",
                wire_format: None,
            }];
            let styles = [("oauth", vec!["jwt-bearer"])];
            let bindings = auth_bindings::bind_providers(&auth_bindings::ProviderPlan {
                members: &members,
                providers: &providers,
                rows: &[],
                styles: &styles,
                operator: &[],
            })
            .unwrap_or_else(|errors| panic!("binds: {errors:?}"));
            let login = bindings
                .implicit
                .iter()
                .find(|one| &*one.name == "p-outbound")
                .expect("core opens the login binding");
            implicit_limits(cfg, login).accept
        };
        let no_token_url = accepting_provider("");
        assert_eq!(
            busbar_kernel::appbuild::instance_limits(
                &no_token_url,
                busbar_kernel::config::min3::PROVIDERS_SECTION,
                "p"
            )
            .accept,
            Accept(Accept::PLAINTEXT),
            "the connection's own acceptance stands for its data dials (PV-2)"
        );
        assert_eq!(
            login_accept(&no_token_url),
            Accept::default(),
            "no token_url: the login binding opens with verified TLS only"
        );
        assert_eq!(
            login_accept(&accepting_provider(
                "    token_url: \"http://127.0.0.1:9/token\"\n"
            )),
            Accept(Accept::PLAINTEXT),
            "a loopback token_url: the login binding takes the provider's acceptance"
        );
    }

    /// PV2-SEC-IDP-REFUSAL: a provider whose `auth` names an `identity-providers:` instance dials its token
    /// endpoint through that instance, which reads its own `insecure_transport`; the provider's acceptance would
    /// widen the provider's data dials instead of the endpoint the operator meant. Refused (BUSBAR-3163) at plan
    /// capture, naming both paths. A style word with no authored instance, a catalog style, no `auth`, or no
    /// acceptance is not refused.
    #[test]
    fn a_provider_acceptance_is_refused_when_its_auth_names_an_identity_provider() {
        let cfg = accepting_provider("");
        let accepted = &cfg.min3.insecure_transport;
        let idp = |name: &str| name == "corp-sso";
        let select = |auth: ProviderAuthSelection| BTreeMap::from([("p".to_owned(), auth)]);
        let refusal = identity_provider_acceptance_refusal(
            accepted,
            &select(ProviderAuthSelection::Instance("corp-sso".into())),
            &idp,
        )
        .expect_err("an identity-providers instance: refused");
        assert!(
            refusal.starts_with(
                "BUSBAR-3163: providers.p.insecure_transport is set, but the provider's auth names the \
                 identity-providers instance 'corp-sso'"
            ),
            "{refusal}"
        );
        assert!(
            refusal.contains("identity-providers.corp-sso.insecure_transport"),
            "{refusal}"
        );
        for auth in [
            ProviderAuthSelection::Instance("jwt-bearer".into()),
            ProviderAuthSelection::Style("jwt-bearer".into()),
            ProviderAuthSelection::Implicit,
        ] {
            assert_eq!(
                identity_provider_acceptance_refusal(accepted, &select(auth), &idp),
                Ok(())
            );
        }
        assert_eq!(
            identity_provider_acceptance_refusal(
                &Default::default(),
                &select(ProviderAuthSelection::Instance("corp-sso".into())),
                &idp,
            ),
            Ok(()),
            "no acceptance on the provider: nothing to refuse"
        );
    }

    /// PV2-SEC-IDP-REFUSAL: the config the refusal guards, through the plan capture boot runs. A provider whose
    /// `auth` names an `identity-providers:` instance and that writes its own `insecure_transport` is refused
    /// (BUSBAR-3163 naming both paths) under the linked images; without the acceptance it is not.
    #[cfg(distribution_root)]
    #[test]
    fn plan_capture_refuses_a_provider_acceptance_whose_auth_names_an_identity_provider() {
        use crate::distribution::config_validation_application::{
            boot_read, linked_provider_planes, Doc,
        };
        let operator = crate::root::test_plugins::bind_operator();
        let defs = std::collections::HashMap::from([(
            "p".to_owned(),
            busbar_contract::yaml::from_str::<busbar_kernel::config::ProviderDef>(
                "protocol: openai\nbase_url: \"https://api.example.com\"\n",
            )
            .expect("the fixture provider definition parses"),
        )]);
        let process = crate::root::boot::images::process().expect("the process plugin resources");
        let plugins = busbar_kernel::config::PluginsCfg {
            enabled: false,
            ..Default::default()
        };
        let files = crate::root::boot::images::prepare(
            &process,
            &busbar_kernel::config::grammar::PhaseOneIn::of(&plugins),
        )
        .map_err(|refusal| refusal.0)
        .expect("the linked images prepare as the start stage prepares them");
        let capture_of = |acceptance: bool| {
            let mut document = Doc::new()
                .model("m", serde_json::json!({ "provider": "p" }))
                .document();
            document["identity-providers"] = serde_json::json!({ "corp-sso": {
                "module": operator,
                "settings": { "sha256": busbar_contract::redacted::sha256_hex(b"idp-refusal") },
            } });
            document["providers"]["p"] =
                serde_json::json!({ "api_key": "none", "auth": "corp-sso" });
            if acceptance {
                document["providers"]["p"]["insecure_transport"] =
                    serde_json::json!({ "accept": "plaintext", "reason": "lab token sidecar" });
            }
            let deploy = boot_read(document).expect("the document reads");
            let resolved = busbar_kernel::config::resolve_with_provider_planes(
                &deploy,
                &defs,
                &linked_provider_planes(),
            )
            .expect("the document resolves");
            capture(&files, &resolved.config, &resolved.catalogs).map(|_| ())
        };
        let refusal =
            capture_of(true).expect_err("the provider's acceptance is refused at plan capture");
        assert!(
            refusal.starts_with(
                "BUSBAR-3163: providers.p.insecure_transport is set, but the provider's auth names the \
                 identity-providers instance 'corp-sso'"
            ),
            "{refusal}"
        );
        assert!(
            refusal.contains("identity-providers.corp-sso.insecure_transport"),
            "{refusal}"
        );
        if let Err(refusal) = capture_of(false) {
            assert!(
                !refusal.contains("BUSBAR-3163"),
                "no acceptance, nothing to refuse: {refusal}"
            );
        }
    }
}

#[cfg(test)]
#[path = "tests/protocol_auth_parity.rs"]
mod protocol_auth_parity;
