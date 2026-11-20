// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::provider_catalog`'s off-path code: the native provider catalog resolved and
//! validated once per configuration, before a serving configuration exists (config validation and
//! the root's provider plan call [`resolve`]). A request only reads the [`CatalogPlan`]s it built.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use busbar_contract::json::{self, SchemaCheck};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::providers::CORE_PROVIDER_KEYS;
use crate::config::{DeployCfg, ModelCfg, PoolCfg, PoolMember, ResolvedProviders};
use crate::plane_driver::provider_catalog::{
    CatalogPlan, CatalogPool, ProviderAuthSelection, ProviderCatalogs, ProviderPlane,
    ResolvedMember, RouteKind,
};

#[derive(Deserialize)]
struct SchemaShape {
    #[serde(default)]
    properties: BTreeMap<String, Value>,
    #[serde(default, rename = "patternProperties")]
    patterns: BTreeMap<String, Value>,
    #[serde(default)]
    required: Vec<String>,
}

struct PlaneSchema<'a> {
    plane: &'a ProviderPlane,
    shape: SchemaShape,
    check: SchemaCheck,
    ownership: SchemaCheck,
}

impl PlaneSchema<'_> {
    fn owns(&self, key: &str) -> bool {
        json::to_vec(&BTreeMap::from([(key, ())]))
            .is_ok_and(|bytes| self.ownership.is_valid(&bytes))
    }
}

impl SchemaShape {
    fn ownership(&self) -> Result<SchemaCheck, json::Error> {
        #[derive(Serialize)]
        struct Ownership<'a> {
            #[serde(rename = "type")]
            kind: &'static str,
            properties: BTreeMap<&'a str, bool>,
            #[serde(rename = "patternProperties")]
            patterns: BTreeMap<&'a str, bool>,
            #[serde(rename = "additionalProperties")]
            additional: bool,
        }
        let schema = Ownership {
            kind: "object",
            properties: self.properties.keys().map(|k| (k.as_str(), true)).collect(),
            patterns: self.patterns.keys().map(|k| (k.as_str(), true)).collect(),
            additional: false,
        };
        SchemaCheck::new(&json::to_vec(&schema)?)
    }
}

fn name_ok(name: &str) -> bool {
    !name.is_empty() && !name.chars().any(char::is_control)
}

fn dialect<'a>(model: &'a ModelCfg, providers: &'a ResolvedProviders) -> Option<&'a str> {
    let provider = providers.get(&model.provider)?;
    Some(
        model
            .protocol
            .as_deref()
            .unwrap_or_else(|| provider.dialect()),
    )
}

fn qualify(instance: &str, model: &str) -> String {
    format!("{instance}{}{model}", crate::governance::PLANE_LANE_SEP)
}

// Length-framed internal keys cannot alias an operator name or another routing domain.
fn walk_key(instance: &str, kind: &str, name: &str) -> String {
    format!("{}:{instance}:{kind}:{}:{name}", instance.len(), name.len())
}

fn source(deploy: &DeployCfg, provider: &str, key: &str) -> &'static str {
    if deploy.providers[provider].authored.keys.contains(key) {
        "config.yaml"
    } else {
        "providers.yaml"
    }
}

fn pointer_source(deploy: &DeployCfg, provider: &str, pointer: &str) -> &'static str {
    let mut parts = pointer
        .strip_prefix('/')
        .unwrap_or(pointer)
        .split('/')
        .map(|s| s.replace("~1", "/").replace("~0", "~"));
    let key = parts.next().unwrap_or_default();
    let entry = &deploy.providers[provider];
    if let Some(member) = parts.next() {
        // The only recursive merge is a string map. Its unchanged members retain their
        // catalog origin even if deployment authored another key of the same map.
        if key == "error_map" {
            if let Some(map) = &entry.error_map {
                return if map.contains_key(&member) {
                    "config.yaml"
                } else {
                    "providers.yaml"
                };
            }
        } else if let Some(map) = entry.options.get(&key).and_then(Value::as_object) {
            if map.values().all(Value::is_string) && !map.contains_key(&member) {
                return "providers.yaml";
            }
        }
    }
    source(deploy, provider, &key)
}

// Do not erase unknown/null required values: the image schema must still judge them. Only
// explicitly declared optional object properties are unset, including objects inside arrays.
fn omit_optional_nulls(value: &mut Value, schema: &Value) {
    match value {
        Value::Object(values) => {
            if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
                let required = schema.get("required").and_then(Value::as_array);
                values.retain(|key, value| {
                    !value.is_null()
                        || !properties.contains_key(key)
                        || required.is_some_and(|keys| keys.iter().any(|k| k.as_str() == Some(key)))
                });
                for (key, value) in values {
                    if let Some(child) = properties.get(key) {
                        omit_optional_nulls(value, child);
                    }
                }
            }
        }
        Value::Array(values) => {
            if let Some(items) = schema.get("items") {
                for value in values {
                    omit_optional_nulls(value, items);
                }
            }
        }
        _ => {}
    }
}

/// One plane's own provider-backed members and groups (ROOT-TERM-CUT G4): the entries at its
/// declared member paths, each read with core's member grammar ([`ModelCfg`]), the groups at its
/// declared group paths, each read with core's group grammar ([`PoolCfg`]), and its block's
/// all-group `upstream_credentials` default. They are served by that plane alone.
#[derive(Default)]
struct Own {
    models: BTreeMap<String, ModelCfg>,
    /// Where each member is written, as its config key path (`<instance>.<path>.<name>`).
    written_at: BTreeMap<String, String>,
    pools: BTreeMap<String, PoolCfg>,
    credentials: Option<busbar_contract::config::UpstreamCreds>,
}

/// The config key path of a member written at `pointer` (RFC 6901) in `instance`'s block.
fn key_path(instance: &str, pointer: &str) -> String {
    pointer
        .split('/')
        .filter(|token| !token.is_empty())
        .fold(instance.to_owned(), |path, token| {
            format!("{path}.{}", token.replace("~1", "/").replace("~0", "~"))
        })
}

/// [`Own`] of `plane`, read from its block in `deploy` (its instance's section). A plane that
/// declares no member path keeps no member of its own. Every refusal names where it is written.
fn own_members(deploy: &DeployCfg, plane: &ProviderPlane) -> Result<Own, Vec<String>> {
    use crate::plane_driver::request_admission::{group_entries, member_entries};
    use busbar_contract::yaml::ValueExt as _;
    let mut own = Own::default();
    if plane.member_paths.is_empty() {
        return Ok(own);
    }
    let Some(block) = deploy.instance_sections.get(plane.instance.as_str()) else {
        return Ok(own);
    };
    let instance = &plane.instance;
    let member_paths: Vec<&str> = plane.member_paths.iter().map(String::as_str).collect();
    let group_paths: Vec<&str> = plane.group_paths.iter().map(String::as_str).collect();
    let mut errors = Vec::new();
    for (name, at, entry) in
        member_entries(block, &member_paths).map_err(|why| vec![format!("{instance}: {why}")])?
    {
        match busbar_contract::yaml::from_value::<ModelCfg>(entry.clone()) {
            Ok(model) => {
                own.written_at
                    .insert(name.clone(), key_path(instance, &at));
                own.models.insert(name, model);
            }
            Err(why) => errors.push(format!("{instance}{at}: {why}")),
        }
    }
    for (name, at, entry) in group_entries(block, &group_paths, &member_paths)
        .map_err(|why| vec![format!("{instance}: {why}")])?
    {
        match busbar_contract::yaml::from_value::<PoolCfg>(entry.clone()) {
            Ok(pool) => {
                own.pools.insert(name, pool);
            }
            Err(why) => errors.push(format!("{instance}{at}: {why}")),
        }
    }
    if let Some(value) = block
        .get(busbar_contract::section::UPSTREAM_CREDENTIALS_KEY)
        .filter(|value| !value.is_null())
    {
        match busbar_contract::yaml::from_value(value.clone()) {
            Ok(credentials) => own.credentials = Some(credentials),
            Err(why) => errors.push(format!(
                "{instance}/{}: {why}",
                busbar_contract::section::UPSTREAM_CREDENTIALS_KEY
            )),
        }
    }
    if errors.is_empty() {
        Ok(own)
    } else {
        Err(errors)
    }
}

/// Resolve real models/pools and validate only the reached images' merged projections.
pub fn resolve(
    deploy: &DeployCfg,
    providers: &ResolvedProviders,
    pools: &HashMap<String, PoolCfg>,
    planes: &[ProviderPlane],
) -> Result<ProviderCatalogs, Vec<String>> {
    let mut errors = Vec::new();
    let mut schemas = Vec::new();
    let mut instances = BTreeSet::new();
    for plane in planes {
        if !name_ok(&plane.instance) || !instances.insert(&plane.instance) {
            errors.push("provider plane instance names must be nonempty and unique".into());
            continue;
        }
        match (
            json::parse_foreign::<SchemaShape>(plane.schema.as_bytes()),
            SchemaCheck::new(plane.schema.as_bytes()),
        ) {
            (Ok(shape), Ok(check)) => match shape.ownership() {
                Ok(ownership) => schemas.push(PlaneSchema {
                    plane,
                    shape,
                    check,
                    ownership,
                }),
                Err(_) => errors.push(format!(
                    "plane {}: invalid provider property declarations",
                    plane.instance
                )),
            },
            _ => errors.push(format!("plane {}: invalid provider schema", plane.instance)),
        }
    }
    for (name, provider) in providers {
        if provider.dialect().is_empty() {
            errors.push(format!(
                "providers.{name}.protocol: required core field is absent"
            ));
        }
        if provider.base_url.is_empty() {
            errors.push(format!(
                "providers.{name}.base_url: required core field is absent"
            ));
        }
    }
    for (name, model) in &deploy.models {
        if model
            .resource
            .as_deref()
            .is_some_and(|resource| !crate::config::groups::valid_selected_identifier(resource))
        {
            errors.push(format!("models.{name}.resource must be a nonempty string of at most 128 UTF-8 bytes without controls"));
        }
        if !name_ok(name) || deploy.pools.pools.contains_key(name) {
            errors.push(format!(
                "models.{name}: invalid or ambiguous model/pool name"
            ));
        }
        let Some(dialect) = dialect(model, providers) else {
            errors.push(format!(
                "models.{name}.provider: model '{name}' references unknown provider '{}'",
                model.provider
            ));
            continue;
        };
        if dialect.is_empty() || !schemas.iter().any(|s| s.plane.dialects.contains(dialect)) {
            errors.push(format!(
                "models.{name}.protocol: no configured provider plane declares the dialect"
            ));
        }
        if model.upstream_model.as_ref().is_some_and(|m| !name_ok(m)) {
            errors.push(format!("models.{name}.upstream_model: invalid model name"));
        }
    }
    // Each plane's own members and groups, judged as the root's are, against that plane alone.
    let mut owned = BTreeMap::<&str, Own>::new();
    for schema in &schemas {
        let plane = schema.plane;
        let own = match own_members(deploy, plane) {
            Ok(own) => own,
            Err(mut refused) => {
                errors.append(&mut refused);
                continue;
            }
        };
        let instance = plane.instance.as_str();
        for (name, model) in &own.models {
            let at = own
                .written_at
                .get(name)
                .cloned()
                .unwrap_or_else(|| format!("{instance}.{name}"));
            if model
                .resource
                .as_deref()
                .is_some_and(|resource| !crate::config::groups::valid_selected_identifier(resource))
            {
                errors.push(format!("{at}.resource must be a nonempty string of at most 128 UTF-8 bytes without controls"));
            }
            if !name_ok(name)
                || own.pools.contains_key(name)
                || deploy.models.contains_key(name)
                || pools.contains_key(name)
            {
                errors.push(format!("{at}: invalid or ambiguous member/group name"));
            }
            // BUSBAR-3128: the refusal lists the valid choices (docs/errors/1.6/BUSBAR-3128.md).
            let Some(dialect) = dialect(model, providers) else {
                let mut names: Vec<&str> = providers.keys().map(String::as_str).collect();
                names.sort_unstable();
                errors.push(format!(
                    "{at}.provider names '{}', which is not defined in the top-level `providers:` map. \
                     Valid providers: {}. Define it there, or fix the reference.",
                    model.provider,
                    if names.is_empty() {
                        "(none configured)".to_owned()
                    } else {
                        names.join(", ")
                    }
                ));
                continue;
            };
            if dialect.is_empty() || !plane.dialects.contains(dialect) {
                let spoken: Vec<&str> = plane.dialects.iter().map(String::as_str).collect();
                errors.push(format!(
                    "{at}.provider '{}' resolves to protocol '{dialect}', but this plane speaks only: {}. \
                     Point it at a provider whose protocol resolves to one of those, or remove the reference.",
                    model.provider,
                    spoken.join(", ")
                ));
            }
            if model.upstream_model.as_ref().is_some_and(|m| !name_ok(m)) {
                errors.push(format!("{at}.upstream_model: invalid model name"));
            }
        }
        for (name, pool) in &own.pools {
            if !name_ok(name) || deploy.models.contains_key(name) || pools.contains_key(name) {
                errors.push(format!(
                    "{instance}.{name}: invalid or ambiguous member/group name"
                ));
            }
            let mut members = BTreeSet::new();
            for member in &pool.members {
                if !own.models.contains_key(member.name()) {
                    errors.push(format!(
                        "{instance}.{name}: member `{}` is no member of this plane",
                        member.name()
                    ));
                }
                if !members.insert(member.name()) {
                    errors.push(format!(
                        "{instance}.{name}: duplicate member {}",
                        member.name()
                    ));
                }
            }
        }
        owned.insert(instance, own);
    }
    let own_model = |schema: &PlaneSchema<'_>, name: &str| {
        owned
            .get(schema.plane.instance.as_str())
            .and_then(|own| own.models.get(name))
    };
    let own_model_providers = |schema: &PlaneSchema<'_>| {
        owned
            .get(schema.plane.instance.as_str())
            .into_iter()
            .flat_map(|own| own.models.values())
            .map(|model| model.provider.as_str())
    };
    let compatible = |schema: &PlaneSchema<'_>, name: &str| {
        deploy
            .models
            .get(name)
            .and_then(|m| dialect(m, providers))
            .is_some_and(|d| schema.plane.dialects.contains(d))
            || own_model(schema, name).is_some()
    };
    for (name, pool) in pools {
        // An empty pool serves nothing and needs no plane: neither 41ba31d8d2 nor d3dc7a93fd states
        // that it is refused (PM ruling), so it is accepted as before.
        if !name_ok(name)
            || (!pool.members.is_empty()
                && !schemas
                    .iter()
                    .any(|s| pool.members.iter().all(|m| compatible(s, m.name()))))
        {
            errors.push(format!(
                "pools.{name}: no configured provider plane serves every member"
            ));
        }
        let mut members = BTreeSet::new();
        for member in &pool.members {
            if !members.insert(member.name()) {
                errors.push(format!("pools.{name}: duplicate member {}", member.name()));
            }
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    let empty_sugars = busbar_contract::secret_ref::Sugars::default();
    let sugars = deploy.grammar.get().map_or(&empty_sugars, |g| &g.sugars);
    let mut projections = BTreeMap::<(String, String), Arc<str>>::new();
    for (name, provider) in providers {
        let reached: Vec<_> = schemas
            .iter()
            .filter(|s| {
                deploy
                    .models
                    .iter()
                    .any(|(m, config)| config.provider == *name && compatible(s, m))
                    || own_model_providers(s).any(|provider| provider == name.as_str())
            })
            .collect();
        let unknown = |key: &str| !CORE_PROVIDER_KEYS.contains(&key);
        if reached.is_empty() {
            for key in deploy.providers[name]
                .authored
                .keys
                .iter()
                .filter(|k| unknown(k))
            {
                errors.push(format!(
                    "config.yaml providers.{name}.{key}: provider is not reached"
                ));
            }
            continue;
        }
        for key in provider.table.keys().filter(|k| unknown(k)) {
            if !reached.iter().any(|s| s.owns(key)) {
                errors.push(format!(
                    "{} providers.{name}.{key}: no reached image owns this property",
                    source(deploy, name, key)
                ));
            }
        }
        for schema in reached {
            let mut projection = serde_json::Map::new();
            for (key, value) in provider
                .table
                .iter()
                .filter(|(k, _)| unknown(k) && schema.owns(k))
            {
                // Optional null is a tombstone; required null is validated, never silently omitted.
                if !value.is_null() || schema.shape.required.contains(key) {
                    let mut value = value.clone();
                    if let Some(shape) = schema.shape.properties.get(key) {
                        omit_optional_nulls(&mut value, shape);
                    }
                    projection.insert(key.clone(), value);
                }
            }
            let projection = Value::Object(projection);
            if let Err(refusal) = crate::plugin_config::check_projection(&projection, sugars) {
                let pointer = match refusal {
                    crate::plugin_config::BindError::StraySecret { pointer } => pointer,
                    _ => "".into(),
                };
                errors.push(format!(
                    "{} providers.{name}{pointer}: StraySecret in plane projection",
                    pointer_source(deploy, name, &pointer)
                ));
                continue;
            }
            let bytes = json::to_vec(&projection)
                .map_err(|_| vec![format!("providers.{name}: projection encoding failed")])?;
            if let Err((pointer, keyword)) = schema.check.validation_paths(&bytes) {
                errors.push(format!(
                    "{} providers.{name}{pointer}: schema {keyword}",
                    pointer_source(deploy, name, &pointer)
                ));
                continue;
            }
            let text = String::from_utf8(bytes)
                .map_err(|_| vec!["provider projection is not UTF-8".into()])?;
            projections.insert(
                (schema.plane.instance.clone(), name.clone()),
                Arc::from(text),
            );
        }
    }
    // Definitions have already passed core Catalog grammar. Unreached menu options are untouched.
    if !errors.is_empty() {
        return Err(errors);
    }
    let inputs = Inputs {
        deploy,
        providers,
        projections: &projections,
    };
    let mut catalogs = BTreeMap::new();
    for schema in &schemas {
        let plane = schema.plane;
        let mut plan = CatalogPlan {
            instance: plane.instance.clone(),
            image: plane.image.clone(),
            pools: BTreeMap::new(),
            selectors: BTreeMap::new(),
            targets: BTreeMap::new(),
        };
        let own = owned.get(plane.instance.as_str());
        // The root's members (served by every plane speaking their dialect) and this plane's own.
        let root = Members {
            models: &|name| deploy.models.get(name),
            credentials: deploy.pools.all_pool_upstream_credentials,
        };
        let own_members = Members {
            models: &|name| own.and_then(|own| own.models.get(name)),
            credentials: own.and_then(|own| own.credentials),
        };
        for (name, pool) in pools {
            if pool.members.iter().all(|m| compatible(schema, m.name()))
                && pool
                    .members
                    .iter()
                    .all(|m| deploy.models.contains_key(m.name()))
            {
                add_pool(
                    &mut plan,
                    name,
                    RouteKind::NamedPool(name.clone()),
                    pool.clone(),
                    &root,
                    &inputs,
                )?;
            }
        }
        let own_pools = own.into_iter().flat_map(|own| own.pools.iter());
        for (name, pool) in own_pools {
            add_pool(
                &mut plan,
                name,
                RouteKind::NamedPool(name.clone()),
                pool.clone(),
                &own_members,
                &inputs,
            )?;
        }
        let direct = deploy
            .models
            .iter()
            .filter(|(name, _)| compatible(schema, name))
            .map(|(name, model)| (name, model, &root))
            .chain(
                own.into_iter()
                    .flat_map(|own| own.models.iter())
                    .map(|(name, model)| (name, model, &own_members)),
            );
        for (name, model, members) in direct {
            let member = PoolMember {
                model: name.clone(),
                weight: 1,
                context_max: None,
                tier: None,
                attempt_timeout_ms: model.attempt_timeout_ms,
                reasoning: model.reasoning,
                tags: Vec::new(),
            };
            add_pool(
                &mut plan,
                name,
                RouteKind::DirectModel(name.clone()),
                PoolCfg {
                    members: vec![member],
                    ..PoolCfg::default()
                },
                members,
                &inputs,
            )?;
        }
        catalogs.insert(plane.instance.clone(), plan);
    }
    Ok(catalogs)
}

/// Where a pool's members are read from: the root's `models:` or one plane's own members (ROOT-TERM-CUT
/// G4), with the all-group `upstream_credentials` default that applies to them.
struct Members<'a> {
    models: &'a dyn Fn(&str) -> Option<&'a ModelCfg>,
    credentials: Option<busbar_contract::config::UpstreamCreds>,
}

/// What every pool of one resolve reads beside its members.
struct Inputs<'a> {
    deploy: &'a DeployCfg,
    providers: &'a ResolvedProviders,
    projections: &'a BTreeMap<(String, String), Arc<str>>,
}

fn add_pool(
    plan: &mut CatalogPlan,
    name: &str,
    kind: RouteKind,
    pool: PoolCfg,
    members: &Members<'_>,
    inputs: &Inputs<'_>,
) -> Result<(), Vec<String>> {
    let Inputs {
        deploy,
        providers,
        projections,
    } = *inputs;
    let domain = match kind {
        RouteKind::NamedPool(_) => "pool",
        RouteKind::DirectModel(_) => "model",
    };
    let key = walk_key(&plan.instance, domain, name);
    for member in &pool.members {
        let model = (members.models)(member.name())
            .ok_or_else(|| vec![format!("validated member `{}` is missing", member.name())])?;
        let provider = &providers[&model.provider];
        let deployed = &deploy.providers[&model.provider];
        let auth_selection = if deployed.authored.unset.contains("auth") {
            ProviderAuthSelection::Implicit
        } else if let Some(auth) = &deployed.auth {
            ProviderAuthSelection::Instance(auth.as_str().to_owned())
        } else if let Some(auth) = &provider.auth {
            ProviderAuthSelection::Style(auth.as_str().to_owned())
        } else {
            ProviderAuthSelection::Implicit
        };
        let mut params = Vec::<(Box<str>, Box<str>)>::new();
        if let Some(path) = &provider.path {
            params.push(("path".into(), path.clone().into()));
        }
        if let Some(cap) = model.default_max_tokens {
            params.push(("default_max_tokens".into(), cap.to_string().into()));
        }
        if let Some(value) = member.reasoning.or(model.reasoning) {
            params.push(("reasoning".into(), value.to_string().into()));
        }
        if let Some(value) = model.prompt_caching {
            params.push(("prompt_caching".into(), value.to_string().into()));
        }
        if let Some(cap) = member.context_max {
            params.push(("context_max".into(), cap.to_string().into()));
        }
        let projection = projections
            .get(&(plan.instance.clone(), model.provider.clone()))
            .ok_or_else(|| vec!["validated provider projection is missing".into()])?;
        plan.targets.insert(
            (key.clone(), qualify(&plan.instance, member.name())),
            ResolvedMember {
                model: member.model.clone(),
                provider: model.provider.clone(),
                auth_selection,
                dialect: model
                    .protocol
                    .clone()
                    .unwrap_or_else(|| provider.dialect().to_owned()),
                wire_model: model
                    .upstream_model
                    .clone()
                    .unwrap_or_else(|| member.model.clone()),
                projection: Arc::clone(projection),
                base_path: provider.path_base.clone().unwrap_or_default(),
                params,
                credential_mode: pool
                    .upstream_credentials
                    .or(members.credentials)
                    .unwrap_or_default(),
                max_concurrent: model.max_concurrent,
                max_requests: model.max_requests,
                attempt_timeout_ms: member
                    .attempt_timeout_ms
                    .or(pool.attempt_timeout_ms)
                    .or(model.attempt_timeout_ms),
                context_max: member.context_max,
                resource: model.resource.clone(),
                health: if provider.api_key.is_none() {
                    None
                } else {
                    provider.health.clone()
                },
            },
        );
    }
    plan.selectors.insert(name.to_owned(), key.clone());
    plan.pools.insert(key, CatalogPool { kind, config: pool });
    Ok(())
}

impl CatalogPlan {
    /// Auth selection shares a provider/dialect binding, while custody remains keyed by the
    /// complete selected pool/member route. This does not select or open an auth port. Keyed once
    /// per configured target, when the root stages the catalog's auth rows.
    pub fn attempt_key(
        &self,
        pool: &str,
        member: &str,
    ) -> Option<crate::auth_bindings::AttemptKey> {
        let target = self.target(pool, member)?;
        Some((
            self.instance.as_str().into(),
            target.provider.as_str().into(),
            target.dialect.as_str().into(),
        ))
    }
}
