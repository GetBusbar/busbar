// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::provider_catalog`'s off-path code: the native provider catalog resolved and
//! validated once per configuration, before a serving configuration exists (config validation and
//! the root's provider plan call [`resolve`]). A request only reads the [`CatalogPlan`]s it built.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_contract::json::{self, SchemaCheck};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::member_sets::{
    read_members, read_sets_folded, MemberCfg, MemberRef, MemberSetCfg, MemberSetDecl, SchemaKeys,
    UPSTREAM_NAME_ROLE,
};
use crate::config::providers::{CORE_PROVIDER_KEYS, LIBRARY_CORE_KEYS};
use crate::config::{DeployCfg, ResolvedProviders};
use crate::plane_driver::provider_catalog::{
    CatalogMemberSet, CatalogPlan, ProviderAuthSelection, ProviderCatalogs, ProviderPlane,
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

/// The wire format a member speaks: its entry's `protocol`, one fact in one place (DESIGN-REFINE PROVIDERS
/// question 1). A member naming `provider:` states none; one that restates a different word is refused
/// ([`restated_protocol`]), so the entry's binding is never presented a second way.
fn wire_format<'a>(member_cfg: &'a MemberCfg, providers: &'a ResolvedProviders) -> Option<&'a str> {
    providers.get(&member_cfg.provider).map(|p| p.protocol())
}

/// The refusal of a member at `at` that restates a protocol other than its entry's. An equal word is the
/// entry's own and is left to the plane's migration to drop; a different one would rebind the entry's
/// credential to another wire format. Names the member, the entry, both words and the fix, never a value.
fn restated_protocol(at: &str, member_cfg: &MemberCfg, entry: &str) -> Option<String> {
    let word = member_cfg.protocol.as_deref()?;
    (word != entry).then(|| {
        format!(
            "{at}.protocol is `{word}`, but `providers.{}` speaks `{entry}`: a member naming `provider:` \
             states no protocol, it speaks the entry's. To serve it as `{word}`, add a second \
             `providers:` entry with `protocol: {word}` (the same destination and credential) and name \
             it in {at}.provider; otherwise remove {at}.protocol",
            member_cfg.provider
        )
    })
}

fn qualify(instance: &str, member: &str) -> String {
    format!("{instance}{}{member}", crate::governance::PLANE_LANE_SEP)
}

// Length-framed internal keys cannot alias an operator name or another routing domain.
fn walk_key(instance: &str, kind: &str, name: &str) -> String {
    format!("{}:{instance}:{kind}:{}:{name}", instance.len(), name.len())
}

/// The configured name a [`walk_key`] frames: what a reader that knows a set by its configured name
/// looks it up by. A key not exactly of that shape (a set held under its own name) is returned
/// unchanged.
pub(crate) fn walk_key_name(key: &str) -> &str {
    framed_name(key).unwrap_or(key)
}

fn framed_name(key: &str) -> Option<&str> {
    let (len, rest) = key.split_once(':')?;
    let rest = rest.get(frame_len(len)?..)?.strip_prefix(':')?;
    let (_kind, rest) = rest.split_once(':')?;
    let (len, name) = rest.split_once(':')?;
    (name.len() == frame_len(len)?).then_some(name)
}

/// A length as [`walk_key`] writes it: decimal digits, no sign, no leading zero.
fn frame_len(digits: &str) -> Option<usize> {
    let canonical = !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    if !canonical {
        return None;
    }
    digits.parse().ok()
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
mod walk_key_name_tests {
    use super::{walk_key, walk_key_name};

    #[test]
    fn a_framed_key_gives_its_name() {
        assert_eq!(walk_key_name(&walk_key("abc", "set", "served")), "served");
        assert_eq!(walk_key_name("3:abc:set:6:served"), "served");
    }

    #[test]
    fn a_plain_name_is_unchanged() {
        assert_eq!(walk_key_name("served"), "served");
        assert_eq!(walk_key_name(""), "");
    }

    #[test]
    fn a_name_containing_the_separator_round_trips() {
        assert_eq!(walk_key_name(&walk_key("a:b", "set", "x:y:z")), "x:y:z");
    }

    #[test]
    fn a_wrong_stated_length_is_unchanged() {
        for key in [
            "3:abc:set:5:served",
            "3:abc:set:7:served",
            "4:abc:set:6:served",
            "3:abc:set:06:served",
            "3:abc:set:+6:served",
        ] {
            assert_eq!(walk_key_name(key), key);
        }
    }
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

/// One plane's own provider-backed members and member sets (ROOT-TERM-CUT G4): the entries at its
/// declared member paths and the member sets at its declared set paths, each read by the one reader
/// ([`read_members`], [`read_sets_folded`]), and its block's
/// all-set `upstream_credentials` default. They are served by that plane alone.
#[derive(Default)]
struct Own {
    entries: BTreeMap<String, MemberCfg>,
    /// Where each member is written, as its config key path (`<section key>.<path>.<name>`).
    written_at: BTreeMap<String, String>,
    groups: BTreeMap<String, MemberSetCfg>,
    credentials: Option<busbar_contract::config::UpstreamCreds>,
    /// The plane's words for its member sets and members, what each refusal of them names.
    words: busbar_contract::member_set::MemberSetWords,
}

/// The config key path of a member written at `pointer` (RFC 6901) in the block under `key`.
fn key_path(key: &str, pointer: &str) -> String {
    pointer
        .split('/')
        .filter(|token| !token.is_empty())
        .fold(key.to_owned(), |path, token| {
            format!("{path}.{}", token.replace("~1", "/").replace("~0", "~"))
        })
}

/// The config key `plane`'s block is written under (its root term, G2): what every refusal of
/// the block names, never the instance name.
fn section_key<'a>(deploy: &'a DeployCfg, plane: &'a ProviderPlane) -> &'a str {
    deploy
        .grammar
        .get()
        .map_or(plane.instance.as_str(), |grammar| {
            grammar.section_key_of(&plane.instance)
        })
}

/// The member keys `plane`'s own settings schema states on a member of one of its member sets:
/// what the one reader keeps for the plane ([`MemberRef::attrs`]) instead of refusing.
fn set_member_keys(plane: &ProviderPlane) -> SchemaKeys {
    use busbar_contract::member_set::SET_MEMBERS_KEY;
    // A plane that declares no set path has no member set, so no set member key is its own.
    let pointers: Vec<String> = plane
        .group_paths
        .iter()
        .map(|set| format!("{set}/{SET_MEMBERS_KEY}/*"))
        .collect();
    SchemaKeys::of(
        plane.settings_schema.as_deref(),
        pointers.iter().map(String::as_str),
    )
}

/// The keys `plane`'s own settings schema states on one of its members (at its member paths): what
/// the one reader keeps for the plane ([`MemberCfg::params`]) instead of refusing, and which of
/// them names a member's far-end name ([`UPSTREAM_NAME_ROLE`]).
fn member_keys(plane: &ProviderPlane) -> SchemaKeys {
    SchemaKeys::of(
        plane.settings_schema.as_deref(),
        plane.member_paths.iter().map(String::as_str),
    )
}

/// One opaque member param as the plane reads it: a flag or a number in its decimal text, a word
/// as written. A list or a mapping is no param.
fn param_text(value: &busbar_contract::yaml::Value) -> Option<String> {
    use busbar_contract::yaml::ValueExt as _;
    if let Some(flag) = value.as_bool() {
        return Some(flag.to_string());
    }
    if let Some(number) = value.as_u64() {
        return Some(number.to_string());
    }
    if let Some(number) = value.as_i64() {
        return Some(number.to_string());
    }
    if let Some(word) = value.as_str() {
        return Some(word.to_owned());
    }
    value.as_f64().map(|number| number.to_string())
}

/// Set the param `key` to `value`: a later statement of one key replaces the earlier one in place.
fn set_param(params: &mut Vec<(Box<str>, Box<str>)>, key: &str, value: String) {
    match params.iter_mut().find(|(held, _)| &**held == key) {
        Some(slot) => slot.1 = value.into(),
        None => params.push((key.into(), value.into())),
    }
}

/// [`Own`] of `plane`, read from its block in `deploy` (its instance's section). A plane that
/// declares no member path keeps no member of its own. Every refusal names where it is written,
/// under the block's section key.
fn own_members(deploy: &DeployCfg, plane: &ProviderPlane) -> Result<Own, Vec<String>> {
    use crate::plane_driver::request_admission::member_entries;
    use busbar_contract::section::{
        reserved_name_refusal, REGISTRATION_HOOKS_KEY, RESERVED_SECTION_KEYS,
        UPSTREAM_CREDENTIALS_KEY, USAGE_OBSERVATIONS_KEY,
    };
    use busbar_contract::yaml::{Value as Yaml, ValueExt as _};
    let mut own = Own {
        words: plane.words,
        ..Own::default()
    };
    if plane.member_paths.is_empty() {
        return Ok(own);
    }
    // Core's words (`hooks`, `upstream_credentials`, the set key) are off the plane's bag: core's view.
    let Some(block) = deploy.core_section(plane.instance.as_str()) else {
        return Ok(own);
    };
    let block = &block;
    let key = section_key(deploy, plane);
    let member_paths: Vec<&str> = plane.member_paths.iter().map(String::as_str).collect();
    let group_paths: Vec<&str> = plane.group_paths.iter().map(String::as_str).collect();
    // Core's words at the block's top level name no member set (1.5.5 refused a member set so named).
    let reserved: Vec<String> = RESERVED_SECTION_KEYS
        .iter()
        .filter(|word| **word != USAGE_OBSERVATIONS_KEY)
        .filter(|word| block.get(**word).is_some_and(Yaml::is_mapping))
        .map(|word| reserved_name_refusal(key, plane.words.set, word))
        .collect();
    if !reserved.is_empty() {
        return Err(reserved);
    }
    let mut errors = Vec::new();
    // A section `hooks` that is no list is refused by the resolve's section-hooks judgement.
    let section_hooks: Vec<String> = block
        .get(REGISTRATION_HOOKS_KEY)
        .and_then(|listed| busbar_contract::yaml::from_value(listed.clone()).ok())
        .unwrap_or_default();
    // The plane's members and member sets, read by the one reader from where the plane says they
    // sit, in its words; a member key the plane's own schema states is kept for it.
    let want_keys: Vec<&str> = plane.want_keys.iter().map(String::as_str).collect();
    let decl = MemberSetDecl {
        instance: plane.instance.as_str(),
        root_term: key,
        member_paths: &member_paths,
        set_paths: &group_paths,
        scope_kinds: &[],
        words: plane.words,
        want_keys: &want_keys,
    };
    for (name, at, _) in
        member_entries(block, &member_paths).map_err(|why| vec![format!("{key}: {why}")])?
    {
        own.written_at.insert(name, key_path(key, &at));
    }
    let members = member_keys(plane);
    let owns_member = |member_key: &str| members.owns(member_key);
    match read_members(block, &decl, &owns_member) {
        Ok(entries) => own.entries = entries,
        Err(mut refused) => errors.append(&mut refused),
    }
    let set_members = set_member_keys(plane);
    let owns = |member_key: &str| set_members.owns(member_key);
    match read_sets_folded(block, &decl, &owns) {
        Ok(groups) => {
            for (name, mut group) in groups {
                // Each hook fires once, first at the section.
                group.gates = crate::config::entity_only_hook_refs(&section_hooks, &group.gates);
                own.groups.insert(name, group);
            }
        }
        Err(mut refused) => errors.append(&mut refused),
    }
    if let Some(value) = block
        .get(UPSTREAM_CREDENTIALS_KEY)
        .filter(|value| !value.is_null())
    {
        let word = value.as_str().map(str::to_owned);
        match busbar_contract::yaml::from_value(value.clone()) {
            Ok(credentials) => own.credentials = Some(credentials),
            // A scalar that names no mode keeps 1.5.5's sentence byte for byte.
            Err(why) => errors.push(format!(
                "the reserved `{key}.{UPSTREAM_CREDENTIALS_KEY}:` all-{key} default must be \
                 `own` or `passthrough`: {}",
                word.map_or_else(
                    || why.to_string(),
                    |word| format!("unknown variant `{word}`, expected `own` or `passthrough`")
                )
            )),
        }
    }
    if errors.is_empty() {
        Ok(own)
    } else {
        Err(errors)
    }
}

/// Every provider the provider planes' own members name (each plane's block at its member
/// paths), each once, in name order: the providers whose protocol the resolve judges. A block its
/// member paths cannot read names none here; the catalog's own read of it refuses it.
#[must_use]
pub fn reached_providers<'d>(deploy: &'d DeployCfg, planes: &[ProviderPlane]) -> Vec<&'d str> {
    use crate::plane_driver::request_admission::member_entries;
    use busbar_contract::yaml::{Value as Yaml, ValueExt as _};
    let mut reached: Vec<&str> = planes
        .iter()
        .filter_map(|plane| {
            let block = deploy.instance_sections.get(plane.instance.as_str())?;
            let paths: Vec<&str> = plane.member_paths.iter().map(String::as_str).collect();
            member_entries(block, &paths).ok()
        })
        .flatten()
        .filter_map(|(_, _, entry)| {
            entry
                .get(busbar_contract::member_set::MEMBER_PROVIDER_KEY)
                .and_then(Yaml::as_str)
        })
        .collect();
    reached.sort();
    reached.dedup();
    reached
}

/// Resolve each provider plane's own members and groups and validate only the reached images'
/// merged projections.
pub fn resolve(
    deploy: &DeployCfg,
    providers: &ResolvedProviders,
    planes: &[ProviderPlane],
) -> Result<ProviderCatalogs, Vec<String>> {
    let mut advisories = crate::config_validate::Advisories::default();
    let result = resolve_advised(deploy, providers, planes, &mut advisories);
    advisories.log();
    result
}

pub(crate) fn resolve_advised(
    deploy: &DeployCfg,
    providers: &ResolvedProviders,
    planes: &[ProviderPlane],
    advisories: &mut crate::config_validate::Advisories,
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
        if provider.protocol().is_empty() {
            errors.push(format!(
                "providers.{name}.protocol: required core field is absent"
            ));
        }
        if provider.base_url.is_empty() && !provider.has_command() {
            errors.push(format!(
                "providers.{name}.base_url: required core field is absent"
            ));
        }
    }
    // Each plane's own members and groups, judged against that plane alone.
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
        let key = section_key(deploy, plane);
        let words = plane.words;
        let (set_word, sets_word, member_word) = (words.set, words.sets, words.member);
        for (name, member_cfg) in &own.entries {
            let at = own
                .written_at
                .get(name)
                .cloned()
                .unwrap_or_else(|| format!("{key}.{name}"));
            if member_cfg
                .resource
                .as_deref()
                .is_some_and(|resource| !crate::config::groups::valid_selected_identifier(resource))
            {
                errors.push(format!("{at}.resource must be a nonempty string of at most 128 UTF-8 bytes without controls"));
            }
            if !name_ok(name) || own.groups.contains_key(name) {
                errors.push(format!("{at}: invalid or ambiguous member/group name"));
            }
            // BUSBAR-3128: the refusal names the member and lists the valid choices
            // (docs/errors/1.6/BUSBAR-3128.md), in 1.5.5's words.
            let Some(wire_format) = wire_format(member_cfg, providers) else {
                let mut names: Vec<&str> = providers.keys().map(String::as_str).collect();
                names.sort();
                errors.push(
                    crate::diagnostics::coded::config_provider_reference_unknown(format!(
                        "{member_word} '{name}' references unknown provider '{}' ({at}.provider); valid \
                         providers: {}. Define it in the top-level `providers:` map, or fix the \
                         reference.",
                        member_cfg.provider,
                        if names.is_empty() {
                            "(none configured)".to_owned()
                        } else {
                            names.join(", ")
                        }
                    ))
                    .into(),
                );
                continue;
            };
            if let Some(refusal) = restated_protocol(&at, member_cfg, wire_format) {
                errors.push(refusal);
            }
            if wire_format.is_empty() || !plane.protocols.contains(wire_format) {
                let spoken: Vec<&str> = plane.protocols.iter().map(String::as_str).collect();
                errors.push(format!(
                    "{at}.provider '{}' resolves to protocol '{wire_format}', but this plane speaks only: {}. \
                     Point it at a provider whose protocol resolves to one of those, or remove the reference.",
                    member_cfg.provider,
                    spoken.join(", ")
                ));
            }
            if let Some(ms) = member_cfg
                .attempt_timeout_ms
                .filter(|ms| *ms > crate::config_validate::MAX_DURATION_MS)
            {
                errors.push(
                    crate::diagnostics::coded::member_set_members_invalid(format!(
                        "{member_word} '{name}' has attempt_timeout_ms: {ms}, above the maximum of {} ms \
                         (30 years, the async runtime's own 'never' horizon); a larger duration \
                         overflows the clock arithmetic it feeds — omit it to disable the cap",
                        crate::config_validate::MAX_DURATION_MS
                    ))
                    .into(),
                );
            }
        }
        // A member of a group is served when it is one of the plane's own, through a provider
        // speaking the plane's wire format; each member that is not is refused once, by its cause.
        for (name, group) in &own.groups {
            if !name_ok(name) {
                errors.push(format!(
                    "{key}.{name}: invalid or ambiguous member/group name"
                ));
            }
            // A group and a provider share one route namespace (`/<name>/...`): the provider is
            // core's connection library, so the clash is core's to refuse.
            if providers.contains_key(name) {
                errors.push(
                    crate::diagnostics::coded::config_name_conflict(format!(
                        "{set_word} name '{name}' conflicts with provider name '{name}'; {sets_word} and \
                         providers must have distinct names"
                    ))
                    .into(),
                );
            }
            let mut members = BTreeSet::new();
            let mut unserved = false;
            for member in &group.members {
                let member_name = member.name();
                match own.entries.get(member_name) {
                    None => errors.push(
                        crate::diagnostics::coded::member_set_members_invalid(format!(
                            "{set_word} '{name}' references unknown {member_word} '{member_name}' ({key}.{name})"
                        ))
                        .into(),
                    ),
                    Some(member_cfg) => match wire_format(member_cfg, providers) {
                        None => errors.push(
                            crate::diagnostics::coded::member_set_members_invalid(format!(
                                "{set_word} '{name}' member '{member_name}' references {member_word} \
                                 '{member_name}', which is defined but whose provider is \
                                 unresolvable; fix that {member_word}'s provider reference (the \
                                 {member_word}'s 'references unknown provider' error is reported \
                                 separately)"
                            ))
                            .into(),
                        ),
                        Some(d) => unserved |= !plane.protocols.contains(d),
                    },
                }
                if !members.insert(member_name) {
                    errors.push(format!("{key}.{name}: duplicate member {member_name}"));
                }
            }
            // An empty group serves nothing and needs no plane: core's group grammar judges it.
            if unserved {
                errors.push(format!(
                    "{key}.{name}: no configured provider plane serves every member"
                ));
            }
        }
        owned.insert(instance, own);
    }
    // The projections are judged beside the members' refusals, so one read reports both.

    let empty_sugars = busbar_contract::secret_ref::Sugars::default();
    let sugars = deploy.grammar.get().map_or(&empty_sugars, |g| &g.sugars);
    let mut projections = BTreeMap::<(String, String), Arc<str>>::new();
    for (name, provider) in providers {
        // An entry belongs to the admitted plane declaring its protocol (D_PROVIDER_PROTOCOL), and that plane's provider
        // schema judges every plane-owned key of it, referenced or not (DESIGN-REFINE PROVIDERS). Until a word is
        // unique across admitted planes (refused at admission), each plane declaring it is a judge.
        let protocol = provider.protocol();
        let owners: Vec<&PlaneSchema<'_>> = schemas
            .iter()
            .filter(|s| s.plane.protocols.contains(protocol))
            .collect();
        let mut referenced = false;
        for schema in &schemas {
            let Some(own) = owned.get(schema.plane.instance.as_str()) else {
                continue;
            };
            for (member, member_cfg) in own.entries.iter().filter(|(_, m)| m.provider == *name) {
                referenced = true;
                // A member whose word its plane does not speak was refused above; one that names its own
                // plane's word beside `provider:` still reaches only an entry its plane owns.
                let spoken = wire_format(member_cfg, providers)
                    .is_some_and(|d| schema.plane.protocols.contains(d));
                if !spoken || schema.plane.protocols.contains(protocol) {
                    continue;
                }
                let at =
                    own.written_at.get(member).cloned().unwrap_or_else(|| {
                        format!("{}.{member}", section_key(deploy, schema.plane))
                    });
                let owner = owners.first().map_or_else(
                    || "which no admitted plane declares".to_owned(),
                    |o| {
                        format!(
                            "which the plane of `{}` declares",
                            section_key(deploy, o.plane)
                        )
                    },
                );
                errors.push(format!(
                    "{at}.provider names `providers.{name}`, which speaks protocol `{protocol}`, {owner}: \
                     a member of `{}` references only an entry its own plane speaks",
                    section_key(deploy, schema.plane)
                ));
            }
        }
        if owners.is_empty() {
            // Inert: no admitted plane speaks it, and no member reaches it (a reference is refused above).
            // A plane with no provider schema (a registration plane) declaring the word owns it.
            let declared = deploy.grammar.prepared().is_some_and(|read| {
                read.declared_protocols()
                    .iter()
                    .any(|word| word == protocol)
            });
            if !referenced && !protocol.is_empty() && !declared {
                let line = format!(
                    "providers.{name} speaks protocol `{protocol}`, which no admitted plane declares; it is \
                     inert until a plane speaking it is installed"
                );
                advisories.warn_line(line);
            }
            continue;
        }
        // Core's keys of a library entry (`allow_private`, `insecure_transport`, ...) are never a plane's.
        let unknown =
            |key: &str| !CORE_PROVIDER_KEYS.contains(&key) && !LIBRARY_CORE_KEYS.contains(&key);
        for key in provider.table.keys().filter(|k| unknown(k)) {
            if !owners.iter().any(|s| s.owns(key)) {
                errors.push(format!(
                    "{} providers.{name}.{key}: the plane declaring protocol `{protocol}` owns no such \
                     provider key",
                    source(deploy, name, key)
                ));
            }
        }
        for schema in owners {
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
            let bytes = json::to_vec(&projection)
                .map_err(|_| vec![format!("providers.{name}: projection encoding failed")])?;
            // The binder's scan reads the custody tree; the projection is read into one from its bytes.
            let tree = busbar_contract::secure::SecureJson::parse(&bytes)
                .map_err(|_| vec![format!("providers.{name}: projection encoding failed")])?;
            let scanned = crate::plugin_config::check_projection(tree.view(), sugars);
            drop(tree);
            if let Err(refusal) = scanned {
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
        // A refusal has no CatalogPlan for the semantic pass to judge. Preserve each group's
        // advisory from the same member/provider facts, including when another group is invalid.
        for own in owned.values() {
            for (name, group) in &own.groups {
                let protocols = group
                    .members
                    .iter()
                    .filter_map(|member| wire_format(own.entries.get(member.name())?, providers));
                crate::config_validate::advise_heterogeneous(
                    own.words.set,
                    name,
                    protocols,
                    advisories,
                );
            }
        }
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
        // LAW 7 (ONE-PATH.md:26-28): a plane whose section the document does not write is not
        // opened, so it has no catalog for a request to select.
        if !deploy
            .instance_sections
            .get(plane.instance.as_str())
            .is_some_and(|section| !section.is_null())
        {
            continue;
        }
        let mut plan = CatalogPlan {
            instance: plane.instance.clone(),
            image: plane.image.clone(),
            words: plane.words,
            member_sets: BTreeMap::new(),
            selectors: BTreeMap::new(),
            targets: BTreeMap::new(),
        };
        let own = owned.get(plane.instance.as_str());
        let member_schema = member_keys(plane);
        let members = Members {
            entries: &|name| own.and_then(|own| own.entries.get(name)),
            credentials: own.and_then(|own| own.credentials),
            capacity_key: plane.want_keys.first().map(String::as_str),
            wire_key: member_schema.with_role(UPSTREAM_NAME_ROLE),
        };
        for (name, group) in own.into_iter().flat_map(|own| own.groups.iter()) {
            add_member_set(
                &mut plan,
                name,
                RouteKind::NamedMemberSet(name.clone()),
                group.clone(),
                &members,
                &inputs,
            )?;
        }
        for (name, member_cfg) in own.into_iter().flat_map(|own| own.entries.iter()) {
            let member = MemberRef {
                attempt_timeout_ms: member_cfg.attempt_timeout_ms,
                ..MemberRef::named(name.clone())
            };
            add_member_set(
                &mut plan,
                name,
                RouteKind::DirectMember(name.clone()),
                MemberSetCfg {
                    members: vec![member],
                    ..MemberSetCfg::default()
                },
                &members,
                &inputs,
            )?;
        }
        catalogs.insert(plane.instance.clone(), plan);
    }
    Ok(catalogs)
}

/// Where a member set's members are read from: one plane's own members (ROOT-TERM-CUT G4), with its
/// block's all-group `upstream_credentials` default.
struct Members<'a> {
    entries: &'a dyn Fn(&str) -> Option<&'a MemberCfg>,
    credentials: Option<busbar_contract::config::UpstreamCreds>,
    /// The plane's first declared want key: the capacity its targets carry as their window.
    capacity_key: Option<&'a str>,
    /// The member key the plane's own schema marks as a member's far-end name
    /// ([`UPSTREAM_NAME_ROLE`]); a member that writes none is sent under its own name.
    wire_key: Option<&'a str>,
}

/// What every member set of one resolve reads beside its members.
struct Inputs<'a> {
    deploy: &'a DeployCfg,
    providers: &'a ResolvedProviders,
    projections: &'a BTreeMap<(String, String), Arc<str>>,
}

fn add_member_set(
    plan: &mut CatalogPlan,
    name: &str,
    kind: RouteKind,
    group: MemberSetCfg,
    members: &Members<'_>,
    inputs: &Inputs<'_>,
) -> Result<(), Vec<String>> {
    let Inputs {
        deploy,
        providers,
        projections,
    } = *inputs;
    // The routing domain is the plane's own word for what is walked: one of its member sets, or
    // one member walked alone.
    let domain = match kind {
        RouteKind::NamedMemberSet(_) => plan.words.set,
        RouteKind::DirectMember(_) => plan.words.member,
    };
    let key = walk_key(&plan.instance, domain, name);
    for member in &group.members {
        let member_cfg = (members.entries)(member.name())
            .ok_or_else(|| vec![format!("validated member `{}` is missing", member.name())])?;
        let provider = &providers[&member_cfg.provider];
        let deployed = &deploy.providers[&member_cfg.provider];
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
        // The plane's own keys of the registration reach it as params, except the far-end name (the
        // target's wire name); a set member's own plane keys win over its registration's, and each
        // capacity it carries reaches the plane under its want key.
        for (param, value) in &member_cfg.params {
            if Some(param.as_str()) == members.wire_key {
                continue;
            }
            if let Some(text) = param_text(value) {
                set_param(&mut params, param, text);
            }
        }
        for (param, value) in &member.attrs {
            if let Some(text) = param_text(value) {
                set_param(&mut params, param, text);
            }
        }
        for (want, capacity) in &member.capacity {
            set_param(&mut params, want, capacity.to_string());
        }
        let projection = projections
            .get(&(plan.instance.clone(), member_cfg.provider.clone()))
            .ok_or_else(|| vec!["validated provider projection is missing".into()])?;
        plan.targets.insert(
            (key.clone(), qualify(&plan.instance, member.name())),
            ResolvedMember {
                member: member.name.clone(),
                provider: member_cfg.provider.clone(),
                auth_selection,
                // The entry's word: a member restating another was refused in `resolve`.
                protocol: provider.protocol().to_owned(),
                wire_name: members
                    .wire_key
                    .and_then(|wire| member_cfg.params.get(wire))
                    .and_then(busbar_contract::yaml::ValueExt::as_str)
                    .map_or_else(|| member.name.clone(), str::to_owned),
                projection: Arc::clone(projection),
                base_path: provider.path_base.clone().unwrap_or_default(),
                params,
                credential_mode: group
                    .upstream_credentials
                    .or(members.credentials)
                    .unwrap_or_default(),
                caller_carrier: None,
                max_concurrent: member_cfg.max_concurrent,
                max_requests: member_cfg.max_requests,
                attempt_timeout_ms: member
                    .attempt_timeout_ms
                    .or(group.attempt_timeout_ms)
                    .or(member_cfg.attempt_timeout_ms),
                context_max: members
                    .capacity_key
                    .and_then(|want| member.capacity.get(want))
                    .and_then(|capacity| usize::try_from(*capacity).ok()),
                resource: member_cfg.resource.clone(),
                health: if provider.api_key.is_none() {
                    None
                } else {
                    provider.health.clone()
                },
            },
        );
    }
    plan.selectors.insert(name.to_owned(), key.clone());
    plan.member_sets.insert(
        key,
        CatalogMemberSet {
            kind,
            config: group,
        },
    );
    Ok(())
}

impl CatalogPlan {
    /// Auth selection shares a provider/wire format binding, while custody remains keyed by the
    /// complete selected member set/member route. This does not select or open an auth port. Keyed once
    /// per configured target, when the root stages the catalog's auth rows.
    pub fn attempt_key(
        &self,
        group: &str,
        member: &str,
    ) -> Option<crate::auth_bindings::AttemptKey> {
        let target = self.target(group, member)?;
        Some((
            self.instance.as_str().into(),
            target.provider.as_str().into(),
            target.protocol.as_str().into(),
        ))
    }
}
