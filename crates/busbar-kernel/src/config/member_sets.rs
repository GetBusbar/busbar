// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ONE READER of a plane's member sets and members, every plane alike.
//!
//! A plane states where its members sit (`D_UPSTREAM_PATH`), where its member sets sit
//! (`D_GROUP_PATH`), the capacities a request may need of a member (`D_WANT_KEY`) and the words an
//! operator reads for both (`D_METRIC_LABEL` `noun.*` slots): [`MemberSetDecl`], made from its row.
//! Core reads the policy words of a member set ([`MemberSetCfg`]) and the kind-level words of a
//! member ([`MemberRef`], [`MemberCfg`]); every other key is the plane's, kept opaque for it when
//! the plane owns it and refused otherwise, in serde's unknown-field sentence.
//!
//! The entries are located by the generic walkers ([`group_entries`], [`member_entries`]); this
//! module only reads what they locate.

use std::collections::BTreeMap;

use busbar_contract::member_set::{
    MemberSetWords, MEMBER_ATTEMPT_TIMEOUT_KEY, MEMBER_NAME_KEY, MEMBER_PROTOCOL_KEYS,
    MEMBER_PROVIDER_KEY, MEMBER_TAGS_KEY, MEMBER_TIER_KEY, MEMBER_WEIGHT_KEY, SET_MEMBERS_KEY,
};
use busbar_contract::plane::PlaneDeclaration;
use busbar_contract::yaml::{Mapping, Value, ValueExt as _};
use serde::{Deserialize, Serialize};

use super::{
    default_weight, is_strategy_name, parse_strategy, AffinityCfg, BreakerCfg, FailoverCfg,
    MemberSetPolicy, OnExhaustedCfg,
};
use crate::plane_driver::request_admission::{group_entries, member_entries};

/// The separator of a lane: `<instance><LANE_SEP><member>` is one member's accounting and health
/// cell on one plane instance.
pub use crate::governance::PLANE_LANE_SEP as LANE_SEP;

/// The lane of `member` on plane `instance`: its accounting and health cell.
#[must_use]
pub fn lane(instance: &str, member: &str) -> String {
    format!("{instance}{LANE_SEP}{member}")
}

/// WHAT ONE ADMITTED PLANE STATES ABOUT ITS MEMBER SETS, read off its row: where its members and
/// member sets sit in its block, the scope kinds its grants and limits name, the words an operator
/// reads for them and the capacities a request may need of a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemberSetDecl<'a> {
    /// The plane's registry key: its instance name.
    pub instance: &'a str,
    /// The config key its block is read under.
    pub root_term: &'a str,
    /// Where its members sit in its block (RFC 6901, each ending in its only `*`).
    pub member_paths: &'a [&'a str],
    /// Where its member sets sit in its block (RFC 6901, each ending in its only `*`).
    pub set_paths: &'a [&'a str],
    /// The scope kinds it declares, in its declared order.
    pub scope_kinds: &'a [&'a str],
    /// The words an operator reads for its member sets and members.
    pub words: MemberSetWords,
    /// The capacity names a request may need of one of its members.
    pub want_keys: &'a [&'a str],
}

impl MemberSetDecl<'static> {
    /// The member-set facts of the plane `decl` declares.
    #[must_use]
    pub fn of(decl: &PlaneDeclaration) -> Self {
        MemberSetDecl {
            instance: decl.key,
            root_term: decl.config_section,
            member_paths: decl.member_paths,
            set_paths: decl.member_set_paths,
            scope_kinds: decl.scope_kinds,
            words: decl.words,
            want_keys: decl.want_keys,
        }
    }
}

/// ONE MEMBER SET as the operator writes it, every plane alike: its members and the policy words
/// core owns (`breaker`, `failover`, `on_exhausted`, `affinity`, `hooks`, `weights`, `tier`,
/// `attempt_timeout_ms`, `repeatable`, `upstream_credentials`, `member_granted`). The customer
/// keys and their rules are the ones the earlier set reader held, so a document loads unchanged.
#[derive(Debug, Clone, Default)]
pub struct MemberSetCfg {
    /// Its members, in written order (the first is the primary of an ordered set).
    pub members: Vec<MemberRef>,
    /// The set's override of its block's `upstream_credentials:` default; `None` inherits it.
    pub upstream_credentials: Option<busbar_contract::config::UpstreamCreds>,
    /// The set's breaker settings; `None` takes the defaults.
    pub breaker: Option<BreakerCfg>,
    /// The set's failover budget and exclusions.
    pub failover: Option<FailoverCfg>,
    /// What the set does when every member is out.
    pub on_exhausted: Option<OnExhaustedCfg>,
    /// The set's session affinity.
    pub affinity: Option<AffinityCfg>,
    /// Its `hooks:` list exactly as written (order and spelling); `None` when it writes none.
    /// `policy`, `gates` and `base_named` are resolved from it and never stand in for it.
    pub hooks: Option<Vec<SetHook>>,
    /// The ordering strategy named in its `hooks:` list (`weighted` when none is).
    pub policy: MemberSetPolicy,
    /// The gates named in its `hooks:` list, in written order.
    pub gates: Vec<String>,
    /// Whether its `hooks:` list named an ordering strategy (so a `default:` hook does not replace
    /// it).
    pub base_named: bool,
    /// Set-level member weights, `{ member: weight }`; a member's own `weight` wins.
    pub weights: BTreeMap<String, u32>,
    /// The set's tier label, for every member that writes none.
    pub tier: Option<String>,
    /// The set's per-attempt cap (ms), for every member that writes none.
    pub attempt_timeout_ms: Option<u64>,
    /// The operations that may be performed twice after a dispatch went out. Empty by default.
    pub repeatable: Vec<String>,
    /// Whether each member admits on its own grant (`member_granted: true`).
    pub member_granted: bool,
}

impl MemberSetCfg {
    /// The set's own knobs folded into its members, as core's member-set grammar defines them,
    /// every plane alike: its `weights` give a member written without its own weight its weight,
    /// and its `tier` and `attempt_timeout_ms` reach every member that states none.
    /// For parsed configuration, use [`read_sets_folded`] to preserve an explicitly written 1.
    pub fn fold_members(&mut self) {
        for member in &mut self.members {
            let weight = if member.weight == default_weight() {
                self.weights.get(&member.name).copied()
            } else {
                None
            };
            member.inherit_set_defaults(weight, &self.tier, self.attempt_timeout_ms);
        }
    }
}

/// ONE MEMBER OF A MEMBER SET: the registration it names and the kind-level member words.
#[derive(Debug, Clone, PartialEq)]
pub struct MemberRef {
    /// The registration it names (`name:`, the plane's member noun, or the bare entry).
    pub name: String,
    /// Its relative weight in the set (1 when unwritten).
    pub weight: u32,
    /// Its tier: a label word, or a rung kept as its decimal text.
    pub tier: Option<String>,
    /// Its per-attempt time-to-response-headers cap (ms) in this set.
    pub attempt_timeout_ms: Option<u64>,
    /// Its free-form tags.
    pub tags: Vec<String>,
    /// The capacities it carries, each under a declared want key.
    pub capacity: BTreeMap<Box<str>, u64>,
    /// The plane's own member keys, as written, for the plane.
    pub attrs: BTreeMap<String, Value>,
}

impl MemberRef {
    fn inherit_set_defaults(
        &mut self,
        weight: Option<u32>,
        tier: &Option<String>,
        attempt_timeout_ms: Option<u64>,
    ) {
        if let Some(weight) = weight {
            self.weight = weight;
        }
        if self.tier.is_none() {
            self.tier.clone_from(tier);
        }
        if self.attempt_timeout_ms.is_none() {
            self.attempt_timeout_ms = attempt_timeout_ms;
        }
    }

    /// A member written as its bare name: weight 1, nothing else.
    #[must_use]
    pub fn named(name: impl Into<String>) -> Self {
        MemberRef {
            name: name.into(),
            weight: default_weight(),
            tier: None,
            attempt_timeout_ms: None,
            tags: Vec::new(),
            capacity: BTreeMap::new(),
            attrs: BTreeMap::new(),
        }
    }

    /// The registration it names.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// THE MEMBER KEYS A PLANE'S OWN SCHEMA STATES at one place of its block: every property its
/// settings schema (`D_SCHEMA`) names for an entry there, and which of them carries an
/// `x-busbar-role` annotation. What the reader keeps for the plane (`owns`) and what names a
/// member's far-end name (the role [`UPSTREAM_NAME_ROLE`]) come from here, never from a list of
/// core's.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SchemaKeys {
    keys: std::collections::BTreeSet<String>,
    roles: BTreeMap<String, String>,
}

/// The schema annotation that marks one member property as the member's far-end name.
const SCHEMA_ROLE_KEY: &str = "x-busbar-role";

/// The `SCHEMA_ROLE_KEY` value of the property naming a member's far-end name.
pub const UPSTREAM_NAME_ROLE: &str = "upstream-name";

/// How deep the schema walk follows `$ref` and combinators before it stops (a cycle ends here).
const SCHEMA_DEPTH: usize = 16;

impl SchemaKeys {
    /// The keys `schema` (a plane's settings schema, JSON) states for an entry at any of
    /// `pointers` (RFC 6901 into the plane's block, `*` for every entry of a map or a list). No
    /// schema, a schema that is no JSON, or a place it says nothing of: no key.
    #[must_use]
    pub fn of<'p>(schema: Option<&str>, pointers: impl IntoIterator<Item = &'p str>) -> Self {
        use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};
        let mut out = SchemaKeys::default();
        let Some(root) =
            schema.and_then(|text| busbar_contract::json::parse_value(text.as_bytes()).ok())
        else {
            return out;
        };
        for pointer in pointers {
            let mut nodes = Vec::new();
            schema_expand(&root, &root, SCHEMA_DEPTH, &mut nodes);
            for token in pointer.split('/').filter(|token| !token.is_empty()) {
                let token = token.replace("~1", "/").replace("~0", "~");
                nodes = schema_step(&root, &nodes, &token);
            }
            for node in nodes {
                let Some(properties) = node.get("properties").and_then(|p| p.as_object()) else {
                    continue;
                };
                for (key, property) in properties.iter() {
                    out.keys.insert(key.to_owned());
                    if let Some(role) = property.get(SCHEMA_ROLE_KEY).and_then(|r| r.as_str()) {
                        out.roles.insert(key.to_owned(), role.to_owned());
                    }
                }
            }
        }
        out
    }

    /// Whether the schema states `key` there.
    #[must_use]
    pub fn owns(&self, key: &str) -> bool {
        self.keys.contains(key)
    }

    /// The key whose property carries the annotation `role`, if one does.
    #[must_use]
    pub fn with_role(&self, role: &str) -> Option<&str> {
        self.roles
            .iter()
            .find(|(_, stated)| stated.as_str() == role)
            .map(|(key, _)| key.as_str())
    }
}

/// `node` and every schema it stands for: its `$ref` target (inside `root`), its `allOf` / `anyOf`
/// / `oneOf` branches and its `then` / `else`, each in turn.
fn schema_expand<'s>(
    root: &'s busbar_contract::json::Value,
    node: &'s busbar_contract::json::Value,
    depth: usize,
    out: &mut Vec<&'s busbar_contract::json::Value>,
) {
    use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};
    if !node.is_object() {
        return;
    }
    if depth == 0 {
        return;
    }
    out.push(node);
    if let Some(target) = node
        .get("$ref")
        .and_then(|reference| reference.as_str())
        .and_then(|reference| reference.strip_prefix('#'))
        .and_then(|pointer| busbar_contract::json::pointer(root, pointer))
    {
        schema_expand(root, target, depth - 1, out);
    }
    for combinator in ["allOf", "anyOf", "oneOf"] {
        for branch in node
            .get(combinator)
            .and_then(|branches| branches.as_array())
            .into_iter()
            .flatten()
        {
            schema_expand(root, branch, depth - 1, out);
        }
    }
    for branch in ["then", "else"] {
        if let Some(branch) = node.get(branch) {
            schema_expand(root, branch, depth - 1, out);
        }
    }
}

/// The schemas of the child `token` (`*`: any child) of an entry each of `nodes` describes: its
/// named property, else what its `additionalProperties`, `patternProperties` and `items` state.
fn schema_step<'s>(
    root: &'s busbar_contract::json::Value,
    nodes: &[&'s busbar_contract::json::Value],
    token: &str,
) -> Vec<&'s busbar_contract::json::Value> {
    use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};
    let mut next = Vec::new();
    for &node in nodes {
        let named = (token != "*")
            .then(|| node.get("properties").and_then(|p| p.get(token)))
            .flatten();
        if let Some(child) = named {
            schema_expand(root, child, SCHEMA_DEPTH, &mut next);
            continue;
        }
        for key in ["additionalProperties", "items"] {
            if let Some(child) = node.get(key) {
                schema_expand(root, child, SCHEMA_DEPTH, &mut next);
            }
        }
        for child in node
            .get("patternProperties")
            .and_then(|patterns| patterns.as_object())
            .into_iter()
            .flat_map(|patterns| patterns.iter().map(|(_, child)| child))
        {
            schema_expand(root, child, SCHEMA_DEPTH, &mut next);
        }
    }
    next
}

/// ONE REGISTRATION at a plane's member path: the connection words core owns and the plane's own
/// keys as opaque params.
#[derive(Debug, Clone, PartialEq)]
pub struct MemberCfg {
    /// The `providers:` entry it is served through.
    pub provider: String,
    /// Its wire protocol override (`protocol:` or its alias); `None` takes the provider's.
    pub protocol: Option<String>,
    /// Its opaque configured selected-rate identity.
    pub resource: Option<Box<str>>,
    /// Its lifetime request cap; `-1` (the default) is unlimited.
    pub max_requests: i64,
    /// Its in-flight cap; `None` is unbounded.
    pub max_concurrent: Option<usize>,
    /// Its per-attempt time-to-response-headers cap (ms).
    pub attempt_timeout_ms: Option<u64>,
    /// The plane's own keys, as written, for the plane.
    pub params: BTreeMap<String, Value>,
}

/// Serde's unknown-field sentence, for a key list known only at run time.
fn unknown_key(key: &str, expected: &[&str]) -> String {
    let listed: Vec<String> = expected.iter().map(|k| format!("`{k}`")).collect();
    match listed.as_slice() {
        [] => format!("unknown field `{key}`, there are no fields"),
        [one] => format!("unknown field `{key}`, expected {one}"),
        [a, b] => format!("unknown field `{key}`, expected {a} or {b}"),
        _ => format!(
            "unknown field `{key}`, expected one of {}",
            listed.join(", ")
        ),
    }
}

/// One entry of a set's `hooks:` list: a bare name, or `{ strategy: word }`. It serializes back
/// to the form and spelling it was written in.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum SetHook {
    /// A bare hook or strategy name.
    Name(String),
    /// An explicit `{ strategy: word }`.
    Strategy {
        /// The strategy word as written.
        strategy: String,
    },
}

/// A set's keys other than its members, as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSet {
    /// Read by [`read_member`], listed so the unknown-field sentence names it.
    #[serde(default, rename = "members")]
    _members: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    breaker: Option<BreakerCfg>,
    #[serde(default)]
    failover: Option<FailoverCfg>,
    #[serde(default)]
    on_exhausted: Option<OnExhaustedCfg>,
    #[serde(default)]
    affinity: Option<AffinityCfg>,
    #[serde(default)]
    hooks: Option<Vec<SetHook>>,
    #[serde(default)]
    upstream_credentials: Option<busbar_contract::config::UpstreamCreds>,
    #[serde(default)]
    weights: BTreeMap<String, u32>,
    #[serde(default)]
    tier: Option<String>,
    #[serde(default)]
    attempt_timeout_ms: Option<u64>,
    #[serde(default)]
    repeatable: Vec<String>,
    #[serde(default)]
    member_granted: bool,
}

/// A registration's core keys, as written.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMember {
    #[serde(default)]
    resource: Option<Box<str>>,
    #[serde(default = "unlimited_requests")]
    max_requests: i64,
    provider: String,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    max_concurrent: Option<usize>,
    #[serde(default)]
    attempt_timeout_ms: Option<u64>,
}

fn unlimited_requests() -> i64 {
    -1
}

/// The core keys of one registration: [`RawMember`]'s.
const MEMBER_CORE_KEYS: [&str; 6] = [
    "resource",
    "max_requests",
    MEMBER_PROVIDER_KEY,
    "max_concurrent",
    MEMBER_ATTEMPT_TIMEOUT_KEY,
    "protocol",
];

/// The strategy, gates and whether a strategy was named, from a set's `hooks:` list. `set` is the
/// declaring plane's word for one member set.
fn split_hooks(
    hooks: Option<Vec<SetHook>>,
    set: &str,
) -> Result<(MemberSetPolicy, Vec<String>, bool), String> {
    let Some(entries) = hooks else {
        return Ok((MemberSetPolicy::default(), Vec::new(), false));
    };
    let mut policy: Option<MemberSetPolicy> = None;
    let mut gates: Vec<String> = Vec::new();
    for entry in entries {
        let (name, strategy) = match entry {
            SetHook::Name(name) => {
                let strategy = is_strategy_name(&name);
                (name, strategy)
            }
            SetHook::Strategy { strategy } => (strategy, true),
        };
        if name.trim().is_empty() {
            return Err(format!(
                "a {set} `hooks:` entry must be a non-empty strategy keyword or hook name"
            ));
        }
        if strategy {
            if policy.is_some() {
                return Err(format!(
                    "a {set} `hooks:` list names more than one ordering strategy; a {set} has one \
                     base ordering"
                ));
            }
            policy = Some(parse_strategy(&name));
        } else {
            gates.push(name);
        }
    }
    let base_named = policy.is_some();
    Ok((policy.unwrap_or_default(), gates, base_named))
}

/// Whether `member`, one entry of a set's `members:` list, names the registration it is: a bare
/// name does; a mapping does when it writes `name` or the declaring plane's own word for one member
/// (`noun.member`), and by nothing else (a key another plane names its members by, `{<word>: x}` on
/// a plane whose member is not that word's object, names nothing here).
#[must_use]
pub fn names_entry(member: &Value, words: MemberSetWords) -> bool {
    member.as_str().is_some()
        || member.as_mapping().is_some_and(|pairs| {
            pairs.iter().any(|(key, _)| {
                key.as_str()
                    .is_some_and(|key| key == MEMBER_NAME_KEY || key == words.member)
            })
        })
}

/// THE REFUSAL OF A MEMBER THAT NAMES NO ENTRY ([`names_entry`]), in the declaring plane's words
/// and naming the keys a member names its entry by: core's member-set members rule (BUSBAR-3105).
#[must_use]
pub fn unnamed_member(words: MemberSetWords) -> String {
    let noun = words.member;
    if noun == MEMBER_NAME_KEY {
        format!("a {noun} names no entry: write `{MEMBER_NAME_KEY}`")
    } else {
        format!("a {noun} names no entry: write `{MEMBER_NAME_KEY}` or `{noun}`")
    }
}

/// One refusal of a member set as read: its text, and whether it is a member that names no entry,
/// which the reader codes itself (BUSBAR-3105, [`unnamed_member`]).
struct Refused {
    why: String,
    unnamed: bool,
}

impl From<String> for Refused {
    fn from(why: String) -> Self {
        Refused {
            why,
            unnamed: false,
        }
    }
}

/// One member of a set's `members:` list: a bare name, or a mapping of the kind-level member words,
/// declared want keys (capacities) and keys the plane `owns` (attrs). A mapping that names no entry
/// ([`names_entry`]) is refused before any of its keys is read.
fn read_member(
    member: &Value,
    decl: &MemberSetDecl,
    owns: &dyn Fn(&str) -> bool,
) -> Result<(MemberRef, bool), Refused> {
    if let Some(name) = member.as_str() {
        return Ok((MemberRef::named(name), false));
    }
    if member.as_mapping().is_some() && !names_entry(member, decl.words) {
        return Err(Refused {
            why: unnamed_member(decl.words),
            unnamed: true,
        });
    }
    let pairs = member
        .as_mapping()
        .ok_or_else(|| format!("a {} is a name or a mapping", decl.words.member))?;
    let noun = decl.words.member;
    let mut name: Option<String> = None;
    let mut out = MemberRef::named(String::new());
    let mut has_weight = false;
    for (key, value) in pairs {
        let key = key
            .as_str()
            .ok_or_else(|| format!("a {noun} key is not text"))?;
        match key {
            k if k == MEMBER_NAME_KEY || k == noun => {
                let written = value
                    .as_str()
                    .ok_or_else(|| format!("`{k}` is no {noun} name"))?;
                if name.replace(written.to_owned()).is_some() {
                    return Err(format!("duplicate field `{k}`").into());
                }
            }
            MEMBER_WEIGHT_KEY => {
                out.weight = busbar_contract::yaml::from_value(value.clone())
                    .map_err(|why| format!("`{MEMBER_WEIGHT_KEY}`: {why}"))?;
                has_weight = true;
            }
            // A key written as null is unwritten, as the earlier typed reader read it.
            MEMBER_TIER_KEY | MEMBER_ATTEMPT_TIMEOUT_KEY if value.is_null() => {}
            k if value.is_null() && decl.want_keys.contains(&k) => {}
            MEMBER_TIER_KEY => {
                out.tier = Some(match (value.as_str(), value.as_u64()) {
                    (Some(word), _) => word.to_owned(),
                    (None, Some(rung)) => rung.to_string(),
                    (None, None) => {
                        return Err(format!(
                            "`{MEMBER_TIER_KEY}` is neither a word nor an unsigned integer"
                        )
                        .into())
                    }
                });
            }
            MEMBER_ATTEMPT_TIMEOUT_KEY => {
                out.attempt_timeout_ms = Some(
                    busbar_contract::yaml::from_value(value.clone())
                        .map_err(|why| format!("`{MEMBER_ATTEMPT_TIMEOUT_KEY}`: {why}"))?,
                );
            }
            MEMBER_TAGS_KEY => {
                out.tags = busbar_contract::yaml::from_value(value.clone())
                    .map_err(|why| format!("`{MEMBER_TAGS_KEY}`: {why}"))?;
            }
            k if decl.want_keys.contains(&k) => {
                let need = value
                    .as_u64()
                    .ok_or_else(|| format!("`{k}` is no unsigned integer capacity"))?;
                out.capacity.insert(Box::from(k), need);
            }
            k if owns(k) => {
                out.attrs.insert(k.to_owned(), value.clone());
            }
            k => {
                let mut expected = vec![MEMBER_NAME_KEY];
                if noun != MEMBER_NAME_KEY {
                    expected.push(noun);
                }
                expected.extend([
                    MEMBER_WEIGHT_KEY,
                    MEMBER_TIER_KEY,
                    MEMBER_ATTEMPT_TIMEOUT_KEY,
                    MEMBER_TAGS_KEY,
                ]);
                expected.extend(decl.want_keys.iter().copied());
                return Err(unknown_key(k, &expected).into());
            }
        }
    }
    out.name = name.ok_or_else(|| Refused {
        why: unnamed_member(decl.words),
        unnamed: true,
    })?;
    Ok((out, has_weight))
}

/// One member set entry, read: its policy words through the shared policy types and its members
/// through [`read_member`].
fn read_set(
    entry: &Value,
    decl: &MemberSetDecl,
    owns: &dyn Fn(&str) -> bool,
    fold_defaults: bool,
) -> Result<MemberSetCfg, Refused> {
    let raw: RawSet =
        busbar_contract::yaml::from_value(entry.clone()).map_err(|why| why.to_string())?;
    let hooks = raw.hooks.clone();
    let (policy, gates, base_named) = split_hooks(raw.hooks, decl.words.set)?;
    let members = match entry.get(SET_MEMBERS_KEY) {
        None => Vec::new(),
        Some(list) if list.is_null() => Vec::new(),
        Some(list) => list
            .as_sequence()
            .ok_or_else(|| format!("`{SET_MEMBERS_KEY}:` is no list of {}", decl.words.members))?
            .iter()
            .enumerate()
            .map(|(at, member)| {
                let (mut member, has_weight) =
                    read_member(member, decl, owns).map_err(|refused| Refused {
                        why: format!("`{SET_MEMBERS_KEY}` {at}: {}", refused.why),
                        unnamed: refused.unnamed,
                    })?;
                if fold_defaults {
                    let weight = if has_weight {
                        None
                    } else {
                        raw.weights.get(&member.name).copied()
                    };
                    member.inherit_set_defaults(weight, &raw.tier, raw.attempt_timeout_ms);
                }
                Ok(member)
            })
            .collect::<Result<Vec<_>, Refused>>()?,
    };
    Ok(MemberSetCfg {
        members,
        upstream_credentials: raw.upstream_credentials,
        breaker: raw.breaker,
        failover: raw.failover,
        on_exhausted: raw.on_exhausted,
        affinity: raw.affinity,
        hooks,
        policy,
        gates,
        base_named,
        weights: raw.weights,
        tier: raw.tier,
        attempt_timeout_ms: raw.attempt_timeout_ms,
        repeatable: raw.repeatable,
        member_granted: raw.member_granted,
    })
}

/// One registration, read: its core keys and, for each key the plane `owns`, an opaque param.
fn read_member_cfg(entry: &Value, owns: &dyn Fn(&str) -> bool) -> Result<MemberCfg, String> {
    let pairs = entry
        .as_mapping()
        .ok_or_else(|| "a registration must be a mapping".to_owned())?;
    let mut core = Mapping::new();
    let mut params = BTreeMap::new();
    for (key, value) in pairs {
        let Some(name) = key.as_str() else {
            return Err("a registration key is not text".to_owned());
        };
        if MEMBER_CORE_KEYS.contains(&name) || MEMBER_PROTOCOL_KEYS.contains(&name) {
            core.push((key.clone(), value.clone()));
        } else if owns(name) {
            params.insert(name.to_owned(), value.clone());
        } else {
            return Err(unknown_key(name, &MEMBER_CORE_KEYS));
        }
    }
    let raw: RawMember =
        busbar_contract::yaml::from_value(Value::from(core)).map_err(|why| why.to_string())?;
    Ok(MemberCfg {
        provider: raw.provider,
        protocol: raw.protocol,
        resource: raw.resource,
        max_requests: raw.max_requests,
        max_concurrent: raw.max_concurrent,
        attempt_timeout_ms: raw.attempt_timeout_ms,
        params,
    })
}

/// EVERY MEMBER SET of plane `decl` in its `block`, by name: each entry the generic walker locates
/// at the plane's set paths, read. `owns` says which member keys the plane's own member schema
/// owns (kept as `attrs`); any other unknown key is refused. A plane that states no set path has no
/// member set. A member that names no entry is refused under its own code (BUSBAR-3105).
///
/// # Errors
/// Every refusal, each naming where it is written under the plane's root term.
pub fn read_sets(
    block: &Value,
    decl: &MemberSetDecl,
    owns: &dyn Fn(&str) -> bool,
) -> Result<BTreeMap<String, MemberSetCfg>, Vec<String>> {
    read_sets_with_defaults(block, decl, owns, false)
}

/// Read member sets and apply their defaults while the reader still knows which weights
/// were explicitly written. In particular, a member's explicit weight of 1 takes precedence.
///
/// # Errors
/// See [`read_sets`].
pub fn read_sets_folded(
    block: &Value,
    decl: &MemberSetDecl,
    owns: &dyn Fn(&str) -> bool,
) -> Result<BTreeMap<String, MemberSetCfg>, Vec<String>> {
    read_sets_with_defaults(block, decl, owns, true)
}

fn read_sets_with_defaults(
    block: &Value,
    decl: &MemberSetDecl,
    owns: &dyn Fn(&str) -> bool,
    fold_defaults: bool,
) -> Result<BTreeMap<String, MemberSetCfg>, Vec<String>> {
    let root = decl.root_term;
    let entries = group_entries(block, decl.set_paths, decl.member_paths)
        .map_err(|why| vec![format!("{root}: {why}")])?;
    let mut sets = BTreeMap::new();
    let mut errors = Vec::new();
    for (name, at, entry) in entries {
        match read_set(entry, decl, owns, fold_defaults) {
            Ok(set) => {
                sets.insert(name, set);
            }
            Err(Refused {
                why,
                unnamed: false,
            }) => errors.push(format!("{root}{at}: {why}")),
            Err(Refused { why, unnamed: true }) => errors.push(
                crate::diagnostics::coded::member_set_members_invalid(format!("{root}{at}: {why}"))
                    .to_string(),
            ),
        }
    }
    if errors.is_empty() {
        Ok(sets)
    } else {
        Err(errors)
    }
}

/// EVERY REGISTRATION of plane `decl` in its `block`, by name: each entry the generic walker
/// locates at the plane's member paths, read. `owns` says which keys the plane's own member schema
/// owns (kept as `params`); any other unknown key is refused.
///
/// # Errors
/// Every refusal, each naming where it is written under the plane's root term.
pub fn read_members(
    block: &Value,
    decl: &MemberSetDecl,
    owns: &dyn Fn(&str) -> bool,
) -> Result<BTreeMap<String, MemberCfg>, Vec<String>> {
    let root = decl.root_term;
    let entries =
        member_entries(block, decl.member_paths).map_err(|why| vec![format!("{root}: {why}")])?;
    let mut members = BTreeMap::new();
    let mut errors = Vec::new();
    for (name, at, entry) in entries {
        match read_member_cfg(entry, owns) {
            Ok(member) => {
                members.insert(name, member);
            }
            Err(why) => errors.push(format!("{root}{at}: {why}")),
        }
    }
    if errors.is_empty() {
        Ok(members)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
mod tests {
    use super::*;

    /// A made-up plane: its members are trucks, its member sets convoys, and a request may need a
    /// truck's `payload_max`.
    const CONVOYS: MemberSetDecl<'static> = MemberSetDecl {
        instance: "haulage",
        root_term: "fleet",
        member_paths: &["/trucks/*"],
        set_paths: &["/convoys/*"],
        scope_kinds: &["convoy"],
        words: MemberSetWords {
            set: "convoy",
            sets: "convoys",
            member: "truck",
            members: "trucks",
        },
        want_keys: &["payload_max"],
    };

    fn block(text: &str) -> Value {
        busbar_contract::yaml::from_str::<Value>(text).expect("the block is YAML")
    }

    fn axles(key: &str) -> bool {
        key == "axles"
    }

    fn nothing(_: &str) -> bool {
        false
    }

    #[test]
    fn a_set_s_members_read_bare_by_name_and_by_the_plane_s_noun() {
        let sets = read_sets(
            &block(
                "convoys:\n  north:\n    members:\n      - t1\n      - { name: t2, weight: 3, tier: large }\n      - { truck: t3, payload_max: 9000, axles: 6, tags: [night], attempt_timeout_ms: 50 }\n",
            ),
            &CONVOYS,
            &axles,
        )
        .expect("the convoy reads");
        let north = &sets["north"];
        assert_eq!(north.members[0], MemberRef::named("t1"));
        assert_eq!(north.members[1].name, "t2");
        assert_eq!(north.members[1].weight, 3);
        assert_eq!(north.members[1].tier.as_deref(), Some("large"));
        let t3 = &north.members[2];
        assert_eq!(t3.name, "t3", "the plane's member noun names the entry");
        assert_eq!(t3.weight, 1);
        assert_eq!(
            t3.capacity.get("payload_max"),
            Some(&9000),
            "a want key is a capacity"
        );
        assert_eq!(
            t3.attrs.get("axles").and_then(Value::as_u64),
            Some(6),
            "an owned key is kept"
        );
        assert_eq!(t3.tags, ["night"]);
        assert_eq!(t3.attempt_timeout_ms, Some(50));
    }

    #[test]
    fn inherited_weights_do_not_replace_an_explicit_weight_of_one() {
        let written = block(
            "convoys:
  north:
    members:
      - { name: inline, weight: 1 }
      - inherited
      - { name: mapped }
      - { name: custom, weight: 3 }
    weights: { inline: 9, inherited: 8, mapped: 7, custom: 6 }
    tier: fallback
    attempt_timeout_ms: 90
",
        );
        let sets = read_sets_folded(&written, &CONVOYS, &nothing).unwrap();
        let north = &sets["north"];
        let weights: Vec<_> = north.members.iter().map(|member| member.weight).collect();
        assert_eq!(weights, [1, 8, 7, 3]);
        assert_eq!(north.members[0].tier.as_deref(), Some("fallback"));
        assert_eq!(north.members[0].attempt_timeout_ms, Some(90));

        let unfolded = read_sets(&written, &CONVOYS, &nothing).unwrap();
        assert_eq!(unfolded["north"].members[1].weight, 1);
        assert_eq!(unfolded["north"].members[0].tier, None);
    }

    #[test]
    fn a_member_key_neither_core_s_nor_the_plane_s_is_refused_in_serde_s_sentence() {
        let refused = read_sets(
            &block("convoys:\n  north:\n    members:\n      - { name: t1, colour: red }\n"),
            &CONVOYS,
            &nothing,
        )
        .expect_err("an unknown member key is refused");
        assert_eq!(refused.len(), 1);
        assert!(
            refused[0].starts_with("fleet/convoys/north: "),
            "{refused:?} names where it is written"
        );
        assert!(
            refused[0].ends_with(
                "unknown field `colour`, expected one of `name`, `truck`, `weight`, `tier`, \
                 `attempt_timeout_ms`, `tags`, `payload_max`"
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn a_member_with_no_name_is_refused() {
        let refused = read_sets(
            &block("convoys:\n  north:\n    members:\n      - { weight: 2 }\n"),
            &CONVOYS,
            &nothing,
        )
        .expect_err("a member naming no entry is refused");
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].starts_with("BUSBAR-3105: fleet/convoys/north: `members` 0: ")
                && refused[0].contains("a truck names no entry: write `name` or `truck`"),
            "refused under the member-set members code, naming the plane's own member key: \
             {refused:?}"
        );
    }

    /// A member written by a key that is neither `name` nor the plane's own member noun names no
    /// entry, even when another plane names its members by that key: a convoy's truck is never
    /// a `{model: ..}`.
    #[test]
    fn a_member_named_by_another_plane_s_noun_is_refused_naming_this_plane_s() {
        let refused = read_sets(
            &block("convoys:\n  north:\n    members:\n      - t1\n      - { model: t2 }\n"),
            &CONVOYS,
            &|key: &str| key == "model",
        )
        .expect_err("a member keyed by another plane's noun is refused");
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].starts_with("BUSBAR-3105: fleet/convoys/north: `members` 1: ")
                && refused[0].contains("a truck names no entry: write `name` or `truck`"),
            "{refused:?}"
        );
        assert!(names_entry(&block("{ truck: t2 }"), CONVOYS.words));
        assert!(names_entry(&block("{ name: t2 }"), CONVOYS.words));
        assert!(names_entry(&block("t2"), CONVOYS.words));
        assert!(!names_entry(&block("{ model: t2 }"), CONVOYS.words));
    }

    #[test]
    fn hooks_split_into_one_strategy_and_ordered_gates() {
        let sets = read_sets(
            &block(
                "convoys:\n  north:\n    members: [t1]\n    hooks: [gate-a, cheapest, gate-b]\n    member_granted: true\n  south:\n    members: [t1]\n    hooks: [{ strategy: platoon }]\n  east:\n    members: [t1]\n",
            ),
            &CONVOYS,
            &nothing,
        )
        .expect("the convoys read");
        let north = &sets["north"];
        assert_eq!(north.policy, parse_strategy("cheapest"));
        assert_eq!(north.gates, ["gate-a", "gate-b"]);
        assert!(north.base_named);
        assert!(north.member_granted);
        assert_eq!(
            sets["south"].policy,
            MemberSetPolicy::Named("platoon".to_owned())
        );
        assert!(sets["south"].base_named);
        assert_eq!(sets["east"].policy, MemberSetPolicy::default());
        assert!(!sets["east"].base_named);
        assert!(!sets["east"].member_granted);
    }

    #[test]
    fn two_strategies_and_an_empty_hook_are_refused_in_the_plane_s_words() {
        let refused = read_sets(
            &block(
                "convoys:\n  north:\n    members: [t1]\n    hooks: [cheapest, fastest]\n  south:\n    members: [t1]\n    hooks: ['  ']\n",
            ),
            &CONVOYS,
            &nothing,
        )
        .expect_err("both convoys are refused");
        assert_eq!(refused.len(), 2, "{refused:?}");
        assert!(refused[0].ends_with(
            "a convoy `hooks:` list names more than one ordering strategy; a convoy has one base \
             ordering"
        ));
        assert!(refused[1].ends_with(
            "a convoy `hooks:` entry must be a non-empty strategy keyword or hook name"
        ));
    }

    #[test]
    fn a_set_key_core_does_not_own_is_refused() {
        let refused = read_sets(
            &block("convoys:\n  north:\n    members: [t1]\n    speed: 3\n"),
            &CONVOYS,
            &nothing,
        )
        .expect_err("an unknown set key is refused");
        assert!(refused[0].contains("unknown field `speed`"), "{refused:?}");
    }

    #[test]
    fn registrations_read_core_keys_and_keep_the_plane_s_as_params() {
        let members = read_members(
            &block(
                "trucks:\n  t1: { provider: depot, axles: 4 }\n  t2: { provider: depot, protocol: diesel, max_requests: 9 }\n",
            ),
            &CONVOYS,
            &axles,
        )
        .expect("the trucks read");
        let t1 = &members["t1"];
        assert_eq!(t1.provider, "depot");
        assert_eq!(t1.max_requests, -1);
        assert_eq!(t1.protocol, None);
        assert_eq!(t1.params.get("axles").and_then(Value::as_u64), Some(4));
        let t2 = &members["t2"];
        assert_eq!(
            t2.protocol.as_deref(),
            Some("diesel"),
            "`protocol` is a core key"
        );
        assert_eq!(t2.max_requests, 9);
        assert!(t2.params.is_empty());

        let refused = read_members(
            &block("trucks:\n  t1: { provider: depot, colour: red }\n"),
            &CONVOYS,
            &axles,
        )
        .expect_err("an unknown registration key is refused");
        assert!(
            refused[0].starts_with("fleet/trucks/t1: unknown field `colour`"),
            "{refused:?}"
        );
    }

    #[test]
    fn a_lane_joins_the_instance_and_the_member() {
        assert_eq!(lane("haulage", "t1"), format!("haulage{LANE_SEP}t1"));
        assert_eq!(lane("haulage", "t1"), "haulage\u{1f}t1");
    }

    /// The keys a plane's own settings schema states at a place of its block, through `$ref`,
    /// `anyOf` and `additionalProperties` / `items`, with the far-end-name role: what `owns` reads.
    #[test]
    fn a_plane_s_schema_states_its_own_member_keys() {
        let schema = r##"{"$defs":{"truck":{"properties":{"axles":{"x-busbar-role":"upstream-name"},"colour":{}}},"convoy":{"properties":{"members":{"items":{"properties":{"axles":{}}}}}}},"properties":{"trucks":{"anyOf":[{"additionalProperties":{"$ref":"#/$defs/truck"}},{"type":"null"}]},"convoys":{"additionalProperties":{"$ref":"#/$defs/convoy"}}}}"##;
        let trucks = SchemaKeys::of(Some(schema), ["/trucks/*"]);
        assert!(trucks.owns("axles") && trucks.owns("colour"));
        assert!(!trucks.owns("payload_max"));
        assert_eq!(trucks.with_role(UPSTREAM_NAME_ROLE), Some("axles"));
        let set_members = SchemaKeys::of(Some(schema), ["/convoys/*/members/*"]);
        assert!(set_members.owns("axles"));
        assert!(!set_members.owns("colour"));
        assert_eq!(set_members.with_role(UPSTREAM_NAME_ROLE), None);
        assert_eq!(SchemaKeys::of(None, ["/trucks/*"]), SchemaKeys::default());
        assert_eq!(
            SchemaKeys::of(Some("not json"), ["/trucks/*"]),
            SchemaKeys::default()
        );
    }
}
