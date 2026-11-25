// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The top-level `groups:` block - THE one limit tree. A group is a named
//! enforcement bucket: an ordered list of generic LIMITS plus an optional `parent` forming an
//! acyclic chain (validated). Enforcement walks the chain and ANDs every bucket;
//! `enabled: false` freezes a group (history kept). Keys are PURE AUTH and carry no limits - a key
//! binds to at most one group (`group:` at mint), and a key with no group is authed + unlimited.
//!
//! A limit is `{ <metric>: <amount>, per: <window> }` with exactly ONE metric key:
//!
//! ```yaml
//! limits:
//!   - { requests: 500, per: minute }
//!   - { budget: 1000000, per: month }
//!   - { concurrent: 5 }              # instantaneous - no `per`
//! ```
//!
//! metrics: `requests` | `<unit>` | `budget` | `concurrent`, where `<unit>` is any name of the one
//! list of units (`governance::units`). windows (nouns):
//! `minute` | `hour` | `day` | `month` | `total`. `concurrent` is an in-flight gauge and takes NO
//! `per`; the windowed metrics REQUIRE one (a windowless cap is ambiguous - fail loudly).
//!
//! A `budget` limit counts money unless it names a unit of the list with `of: <unit>`
//! (`{ budget: 10000, of: <unit>, per: month }`): a hard budget of that many of the unit, taking
//! the money budget's `on_exhaust`, `downgrade_to` and `on_exhaustion` exactly as it does.
//!
//! A windowed limit may additionally carry `<scope kind>: <name>`, the key being a scope kind an
//! admitted plane declares (`D_CHECKED_KIND`) - the limit then accounts and enforces per
//! `(group, member set)` instead of group-wide, which is how a budget splits across named member
//! sets (`{ budget: 5000, per: month, <kind>: tier-a }` + `{ budget: 5000, per: month, <kind>: tier-b }`).
//! The named member set must exist (validated at boot / `--validate` / the live config-apply path).
//! `concurrent` takes no scope key (the in-flight gauge is per group). Every word the refusals say
//! about the scope (its key, its member-set noun, its block) is the declaring plane's own.
//!
//! The SHAPES (the serde structs/enums, their `Default`s and their pure accessors) live in
//! `busbar_kernel::config::groups` and are re-exported below at this historical path, so no
//! caller of `busbar_kernel::config::groups::*` moves. This module keeps the tree VALIDATION and the
//! child-provisioning helpers, which touch the member set namespace and are core-only concerns.

use crate::diagnostics::coded;
use std::collections::BTreeMap;

pub use busbar_contract::records::ScopeRef;

/// [`validate_groups_in`] where a member set's existence is judged by its name alone, whatever kind
/// the limit scopes it under.
pub fn validate_groups(
    groups: &std::collections::BTreeMap<String, GroupCfg>,
    member_set_exists: &dyn Fn(&str) -> bool,
    errors: &mut Vec<String>,
) {
    validate_groups_in(groups, &|_, name| member_set_exists(name), errors);
}

/// Judge the group tree: selected-rule shapes, bucket identities, every scoped limit's member set
/// and `downgrade_to` (`scope_exists(kind, name)`: whether a plane declaring scope kind `kind`
/// holds a member set `name`), parents and cycles.
pub fn validate_groups_in(
    groups: &std::collections::BTreeMap<String, GroupCfg>,
    scope_exists: &dyn Fn(&str, &str) -> bool,
    errors: &mut Vec<String>,
) {
    let mut identities: BTreeMap<String, (&str, &str, Option<&ScopeRef>)> = BTreeMap::new();
    for (name, group) in groups {
        for (field, limits) in std::iter::once(("limits", group.limits.as_slice())).chain(
            group
                .child_default
                .iter()
                .map(|template| ("child_default.limits", template.limits.as_slice())),
        ) {
            let mut selected_ids = std::collections::BTreeSet::new();
            for limit in limits {
                if let Some(selected) = &limit.selected {
                    if !valid_selected_identifier(name) {
                        errors.push(coded::config_group_invalid(format!("groups.{name}.{field}: selected-resource group identity must be 1..=128 UTF-8 bytes without controls")).into());
                    }
                    if !selected_ids.insert(selected.id()) {
                        errors.push(
                            coded::config_group_invalid(format!(
                                "groups.{name}.{field}: duplicate selected rule id `{}`",
                                selected.id()
                            ))
                            .into(),
                        );
                    }
                    if !limit.valid_selected_shape() {
                        errors.push(coded::config_group_invalid(format!("groups.{name}.{field}: invalid selected-resource limit combination")).into());
                    }
                }
            }
        }
        for limit in &group.limits {
            if limit.metric == LimitMetric::Concurrent || limit.selected.is_some() {
                continue;
            }
            let Some(window) = limit.per else { continue };
            let components = (name.as_str(), window.as_str(), limit.scope.as_ref());
            let id = crate::cost::group_bucket_id(components.0, components.1, components.2);
            if let Some(previous) = identities.get(&id) {
                if previous != &components {
                    let set = limit
                        .scope
                        .as_ref()
                        .or(previous.2)
                        .map_or_else(|| primary_scope().1, |scope| scope_words(&scope.kind).0);
                    errors.push(coded::config_group_invalid(format!(
                        "groups.{name}.limits has enforcement bucket identity `{id}` also used by \
                         distinct limits of group `{}`; rename the group or its {set} to keep usage separate",
                        previous.0
                    )).into());
                }
            } else {
                identities.insert(id, components);
            }
        }

        let own = group.limits.iter().map(|l| (l, "limits"));
        let tmpl = group
            .child_default
            .iter()
            .flat_map(|cd| cd.limits.iter().map(|l| (l, "child_default.limits")));
        for (limit, field) in own.chain(tmpl) {
            if let Some(scope) = &limit.scope {
                let (kind, value) = (&scope.kind, &scope.value);
                if !scope_exists(kind, value) {
                    let (set, section) = scope_words(kind);
                    errors.push(
                        coded::config_group_invalid(format!(
                            "groups.{name}.{field} has `{kind}: {value}`, but no such {set} exists; \
                         name a {set} from the top-level `{section}:` section or drop the qualifier \
                         for a group-wide limit"
                        ))
                        .into(),
                    );
                }
            }
            if let Some(to) = &limit.downgrade_to {
                let (set, _) = scope_words(&to.kind);
                let (kind, to) = (&to.kind, &to.value);
                if !scope_exists(kind, to) {
                    errors.push(
                        coded::config_group_invalid(format!(
                            "groups.{name}.{field} has `downgrade_to: {to}`, but no such {set} \
                         exists; exhausted traffic needs a real {set} to land on"
                        ))
                        .into(),
                    );
                }
            }
        }
        if let Some(parent) = &group.parent {
            if !groups.contains_key(parent) {
                // K3: the documented flow-style stub, its key escaped (operator text pasted into YAML).
                let key = yaml_key(parent);
                errors.push(
                    coded::config_group_invalid(format!(
                        "groups.{name} names parent '{parent}', which does not exist.\n\
                     Paste this under groups and set its limits:\n\n    \
                     {key}:\n      limits:\n        - {{ requests: 0, per: minute }}\n"
                    ))
                    .into(),
                );
                continue;
            }
        }

        let mut cursor = group.parent.as_deref();
        let mut path = vec![name.as_str()];
        while let Some(cur) = cursor {
            if path.contains(&cur) {
                errors.push(
                    coded::config_group_invalid(format!(
                    "groups chain starting at '{name}' is CYCLIC ({} -> {cur}); break the cycle \
                     by removing one `parent:`",
                    path.join(" -> ")
                ))
                    .into(),
                );
                break;
            }
            path.push(cur);
            cursor = groups.get(cur).and_then(|g| g.parent.as_deref());
        }
    }
}

/// A group name as a one-line YAML mapping key for a paste-ready stub: the YAML scalar writer's
/// form (quoted and escaped when the name needs it), so an operator's group name cannot inject
/// structure into the block they paste. A name the writer refuses or spreads over several lines
/// is written as a JSON string, a valid YAML double-quoted scalar: the stub is never dropped.
fn yaml_key(name: &str) -> String {
    busbar_contract::yaml::to_string(name)
        .ok()
        .map(|text| text.trim_end_matches('\n').to_owned())
        .filter(|text| !text.is_empty() && !text.contains('\n'))
        .or_else(|| busbar_contract::json::to_string(name).ok())
        .unwrap_or_else(|| String::from("\"\""))
}

pub fn resolve_child_default<'a>(
    groups: &'a BTreeMap<String, GroupCfg>,
    parent: &str,
) -> Option<&'a ChildDefault> {
    let mut cursor = Some(parent);
    for _ in 0..=groups.len() {
        let name = cursor?;
        let g = groups.get(name)?;
        if let Some(cd) = &g.child_default {
            return Some(cd);
        }
        cursor = g.parent.as_deref();
    }
    None
}

pub fn provision_child(groups: &BTreeMap<String, GroupCfg>, parent: &str) -> GroupCfg {
    let limits = resolve_child_default(groups, parent)
        .map(|cd| cd.limits.clone())
        .unwrap_or_default();
    GroupCfg {
        parent: Some(parent.to_string()),
        limits,
        ..Default::default()
    }
}

/// The scope kinds a limit may name its member set under: every kind an admitted plane declares
/// (`D_CHECKED_KIND`), once each, in plane order then each plane's declared order. None is core's
/// own word: a 1.5.5 limit's scope key loads because the plane that owns it declares that kind.
fn scope_kinds() -> Vec<&'static str> {
    let mut kinds: Vec<&'static str> = Vec::new();
    for kind in crate::plane_driver::registry::declared_scope_kinds() {
        if !kinds.contains(&kind) {
            kinds.push(kind);
        }
    }
    kinds
}

/// The words of the plane declaring scope kind `kind`, as its refusals say them: the noun of one
/// of its member sets (`noun.member_set`) and the section its block is read under. A kind no
/// admitted plane declares reads with core's own member-set noun and a placeholder section.
fn scope_words(kind: &str) -> (&'static str, &'static str) {
    let decls = crate::plane_driver::registry::plane_decls();
    match decls
        .iter()
        .find(|decl| decl.scope_kinds.iter().any(|k| *k == kind))
    {
        Some(decl) => (decl.words.set, decl.config_section),
        None => (
            busbar_contract::member_set::MemberSetWords::CORE.set,
            "<section>",
        ),
    }
}

/// The scope kind a refusal names when the limit itself names none, and that kind's member-set
/// noun: the first declared kind ([`scope_kinds`]), else core's own placeholder words.
fn primary_scope() -> (&'static str, &'static str) {
    scope_kinds().first().copied().map_or(
        (
            "<scope>",
            busbar_contract::member_set::MemberSetWords::CORE.set,
        ),
        |kind| (kind, scope_words(kind).0),
    )
}

#[cfg(test)]
#[path = "tests/groups_tests.rs"]
mod tests;

use std::fmt;

use serde::de::{self, Deserializer, MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};

/// One `groups:` entry.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GroupCfg {
    /// Optional parent group, forming the enforcement chain (acyclic; validated at
    /// boot / `--validate`).
    #[serde(default)]
    pub parent: Option<String>,
    /// `false` FREEZES the group: every request charging through it is rejected while its history
    /// is kept. Default `true`.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// The group's limits, enforced together (AND). Order preserved (ordered list).
    #[serde(default)]
    pub limits: Vec<LimitCfg>,
    /// Template limits stamped onto any CHILD group auto-provisioned under this one (e.g. a
    /// `user:<sub>` leaf created on first self-mint). Lookup is nearest-ancestor-wins: provisioning
    /// walks up from the immediate parent and uses the first `child_default` it finds; none anywhere
    /// -> the new child is inherit-only (no own limits, capped by the parent chain). Absent when a
    /// group sets no template. Does NOT affect enforcement of THIS group — provisioning-time only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub child_default: Option<ChildDefault>,
}

impl Default for GroupCfg {
    fn default() -> Self {
        GroupCfg {
            parent: None,
            enabled: true,
            limits: Vec::new(),
            child_default: None,
        }
    }
}

/// The limit template a group hands to its auto-provisioned children (see `GroupCfg::child_default`).
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct ChildDefault {
    /// Limits copied onto a newly auto-created child group. Same `{ <metric>: <amount>, per: <window> }`
    /// shape as any group's `limits`.
    #[serde(default)]
    pub limits: Vec<LimitCfg>,
}

pub(crate) fn default_true() -> bool {
    true
}

/// The metric a limit caps. The order is the order a bucket's caps are checked in, so a refusal
/// names the same metric whichever order the operator wrote the limits in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LimitMetric {
    /// Request count per window.
    Requests,
    /// The count of one unit of the one list (`governance::units`) per window, under the unit's
    /// own name as the declaration states it.
    Unit(&'static str),
    /// Spend (cents, abstract minor units, derived from the ledger x rate_card) per window.
    Budget,
    /// In-flight request gauge - instantaneous, no window.
    Concurrent,
}

impl LimitMetric {
    /// Core's own metrics, the ones that are not a unit, in check order.
    const CORE: [LimitMetric; 3] = [
        LimitMetric::Requests,
        LimitMetric::Budget,
        LimitMetric::Concurrent,
    ];

    /// The metric a limit key names, if it names one: one of core's own words, else a name the
    /// one list of units answers for (`units::unit_name`). A key of the limit map's other
    /// settings (`is_setting_key`) is never a metric, whatever a plane declared.
    pub fn from_key(key: &str) -> Option<LimitMetric> {
        if let Some(core) = Self::CORE.iter().copied().find(|m| m.as_str() == key) {
            return Some(core);
        }
        if is_setting_key(key) {
            return None;
        }
        crate::governance::units::unit_name(key).map(LimitMetric::Unit)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            LimitMetric::Requests => "requests",
            LimitMetric::Unit(name) => name,
            LimitMetric::Budget => "budget",
            LimitMetric::Concurrent => "concurrent",
        }
    }
}

/// A limit's accounting window (nouns only).
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum LimitWindow {
    Minute,
    Hour,
    Day,
    Month,
    Total,
}

impl LimitWindow {
    pub const ALL: [LimitWindow; 5] = [
        LimitWindow::Minute,
        LimitWindow::Hour,
        LimitWindow::Day,
        LimitWindow::Month,
        LimitWindow::Total,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            LimitWindow::Minute => "minute",
            LimitWindow::Hour => "hour",
            LimitWindow::Day => "day",
            LimitWindow::Month => "month",
            LimitWindow::Total => "total",
        }
    }
}

/// One parsed limit: exactly one metric key + its amount, plus the window for windowed metrics.
/// The `{ <metric>: amount, per: window }` shape is enforced at DESERIALIZE time (not a later
/// validation pass), so a malformed limit fails with a precise error at parse.
#[derive(Debug, Clone, PartialEq)]
pub struct LimitCfg {
    pub metric: LimitMetric,
    pub amount: u64,
    /// `Some` for `requests`/a unit/`budget` (required); ALWAYS `None` for `concurrent`.
    pub per: Option<LimitWindow>,
    /// `Some(scope)` scopes the limit to traffic dispatched through that scope - accounting
    /// becomes per `(group, scope)`. `None` = group-wide (every request charges it). ALWAYS
    /// `None` for `concurrent`. On the WIRE the YAML key is the scope's kind itself,
    /// `<kind>: <name>` for a kind an admitted plane declares (never a generic
    /// `scope: {kind, value}` object), and decodes to that `kind`. The member set's existence is
    /// validated against the config's registered universe for that scope's kind.
    pub scope: Option<ScopeRef>,
    /// What BUDGET exhaustion does: `block` (the default when absent -
    /// today's 429/quota rejection) or `downgrade` (the request re-admits and dispatches through
    /// `downgrade_to` instead of being refused - expensive calls get cheaper, not blocked).
    /// `downgrade` requires `downgrade_to` + a scope key + the `budget` metric (validated).
    pub on_exhaust: Option<OnExhaust>,
    /// The scope a `downgrade` sends exhausted traffic to. Present iff `on_exhaust: downgrade`.
    /// Its kind is the limit's own scope kind; the YAML key stays `downgrade_to: <name>`.
    pub downgrade_to: Option<ScopeRef>,
    /// What this BUDGET limit running dry does to a live session or stream unit: absent = cut it
    /// at the checkpoint (the default), `finish` = let it finish ([`OnExhaustion`]).
    pub on_exhaustion: Option<OnExhaustion>,
    /// Process-local per-key selected-resource policy, separate from monetary buckets.
    pub selected: Option<SelectedLimitCfg>,
    /// For a `budget` limit, the unit of the one list (`governance::units`) it counts, as the
    /// registry states the name: `{ budget: N, of: <unit>, per: <window> }` is a hard budget of N
    /// of that unit. `None` (the key absent) is money (each count at its price), exactly as
    /// every earlier configuration writes it. Always `None` beside any other metric.
    pub of: Option<&'static str>,
}

/// The configured identity of a selected-resource rule. Construction validates the wire grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedLimitCfg {
    id: Box<str>,
    instance: Box<str>,
    resource: Box<str>,
}

pub fn valid_selected_identifier(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
}

impl SelectedLimitCfg {
    fn parse(id: String, selector: String) -> Result<Self, &'static str> {
        let Some((instance, resource)) = selector.split_once('/') else {
            return Err("upstream_resource must name instance/resource");
        };
        if !valid_selected_identifier(&id)
            || !valid_selected_identifier(instance)
            || !valid_selected_identifier(resource)
        {
            return Err("selected rule id, instance and resource must each be 1..=128 UTF-8 bytes without controls");
        }
        Ok(Self {
            id: id.into(),
            instance: instance.into(),
            resource: resource.into(),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn instance(&self) -> &str {
        &self.instance
    }
    pub fn resource(&self) -> &str {
        &self.resource
    }
    pub fn selector(&self) -> String {
        format!("{}/{}", self.instance, self.resource)
    }
}

impl LimitCfg {
    pub(crate) fn valid_selected_shape(&self) -> bool {
        self.selected.is_some()
            && matches!(self.metric, LimitMetric::Requests | LimitMetric::Unit(_))
            && self.per == Some(LimitWindow::Minute)
            && self.scope.is_none()
            && self.on_exhaust.is_none()
            && self.downgrade_to.is_none()
            && self.on_exhaustion.is_none()
    }
}

/// The budget-exhaustion behavior a limit may declare (see [`LimitCfg::on_exhaust`]).
#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OnExhaust {
    /// Refuse the request (429 / the vendor's quota status) - the default.
    Block,
    /// Re-route the request through `downgrade_to` instead of refusing it.
    Downgrade,
}

impl<'de> Deserialize<'de> for OnExhaust {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OnExhaustVisitor;

        impl Visitor<'_> for OnExhaustVisitor {
            type Value = OnExhaust;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("`block` or `downgrade`")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<OnExhaust, E> {
                match v {
                    "block" => Ok(OnExhaust::Block),
                    "downgrade" => Ok(OnExhaust::Downgrade),
                    // `finish` belongs to the 1.6.0 key `on_exhaustion` (what a dry budget does to a
                    // live session or stream unit), not to 1.5.5's admission behavior.
                    "finish" => Err(E::custom(
                        "`on_exhaust` takes `block` or `downgrade`; to let a live session or \
                         stream unit finish when this budget runs dry, write \
                         `on_exhaustion: finish`",
                    )),
                    other => Err(E::unknown_variant(other, &["block", "downgrade"])),
                }
            }
        }

        deserializer.deserialize_str(OnExhaustVisitor)
    }
}

/// What a dry BUDGET limit does to a live SESSION or STREAM unit (a unit that opened a session:
/// a duplex session, a framed session, a held stream). Absent, the default: the unit is CUT at
/// the usage checkpoint that dries the limit. `finish` is the per-limit opt-in that lets it finish
/// (still bounded by `session_max_secs`); the overshoot is recorded. A request unit always finishes
/// (W2f), whatever its limits say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnExhaustion {
    /// A live session or stream unit on this limit finishes instead of being cut.
    Finish,
}

impl OnExhaustion {
    pub fn as_str(self) -> &'static str {
        match self {
            OnExhaustion::Finish => "finish",
        }
    }
}

/// The refusal of any `on_exhaustion` value but `finish`, `what` spelled as the operator wrote it.
fn on_exhaustion_refused<E: de::Error>(what: &str) -> E {
    E::custom(format!(
        "`on_exhaustion: {what}` is not accepted: the only value is `finish` (a live session or \
         stream unit on this budget finishes instead of being cut); omit the key to cut, the \
         default"
    ))
}

impl<'de> Deserialize<'de> for OnExhaustion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct OnExhaustionVisitor;

        impl Visitor<'_> for OnExhaustionVisitor {
            type Value = OnExhaustion;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("`finish`")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<OnExhaustion, E> {
                match v {
                    "finish" => Ok(OnExhaustion::Finish),
                    other => Err(on_exhaustion_refused(other)),
                }
            }

            fn visit_unit<E: de::Error>(self) -> Result<OnExhaustion, E> {
                Err(on_exhaustion_refused("null"))
            }

            fn visit_none<E: de::Error>(self) -> Result<OnExhaustion, E> {
                Err(on_exhaustion_refused("null"))
            }
        }

        deserializer.deserialize_any(OnExhaustionVisitor)
    }
}

impl Serialize for OnExhaustion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// The fixed keys of a limit map's settings, the keys that are not its metric, as the unknown-key
/// refusal lists them behind the metric names, in 1.5.5's order: `per`, then (listed by
/// [`limit_keys`], not here) every declared scope kind ([`scope_kinds`]), then the rest.
/// `on_exhaustion` (1.6.0) is accepted but not listed: BOOT-P29 keeps it out of the refusal
/// (CHANGELOG [1.6.0]).
const LIMIT_KEYS: &[&str] = &[
    PER_KEY,
    "on_exhaust",
    "downgrade_to",
    "id",
    "upstream_resource",
    "per_key",
    "enforcement",
];

/// Whether `key` is one of a limit map's settings: such a key keeps its meaning and is never read
/// as a metric, whatever name a plane declared.
fn is_setting_key(key: &str) -> bool {
    key == "on_exhaustion"
        || key == OF_KEY
        || LIMIT_KEYS.contains(&key)
        || scope_kinds().contains(&key)
}

/// The window key, the first of [`LIMIT_KEYS`]: the declared scope kinds are listed right behind it.
const PER_KEY: &str = "per";

/// The key naming the unit a budget counts (`{ budget: N, of: <unit>, per: <window> }`). Like
/// `on_exhaustion` it is accepted but not listed in the unknown-key refusal, so every earlier
/// refusal text is unchanged.
const OF_KEY: &str = "of";

/// The refusal of a budget's `of` that names no unit of the one list: the one text of every
/// surface that takes a unit's name, listing the names the registry answers for.
fn unknown_unit<E: de::Error>(name: &str) -> E {
    let mut msg = String::from("`");
    msg.push_str(name);
    msg.push_str("` is not a unit any admitted plane ledgers; the units are: ");
    let mut first = true;
    crate::governance::units::each_unit_name(|unit| {
        if !first {
            msg.push_str(", ");
        }
        first = false;
        msg.push_str(unit);
    });
    E::custom(msg)
}

/// Call `each` with every metric name, in the order the refusals list them: `requests`, every
/// name of the one list of units (`units::each_unit_name`, read from the declarations), then
/// `budget` and `concurrent`. Every unit name comes from the admitted planes' declarations.
fn each_metric_word(mut each: impl FnMut(&'static str)) {
    each(LimitMetric::Requests.as_str());
    crate::governance::units::each_unit_name(&mut each);
    each(LimitMetric::Budget.as_str());
    each(LimitMetric::Concurrent.as_str());
}

/// Every key the unknown-key refusal lists: the metric names ([`each_metric_word`]) then
/// [`LIMIT_KEYS`], the declared scope kinds behind its `per`. The list is kept for the process and
/// built again only when the declared units or scope kinds change, so the refusal keeps the
/// deserializer's own unknown-field wording (it takes a `'static` list) and the text kept is
/// bounded by the declarations, not by the refusals.
fn limit_keys() -> &'static [&'static str] {
    static KEPT: std::sync::Mutex<&'static [&'static str]> = std::sync::Mutex::new(&[]);
    let kinds = scope_kinds();
    let mut keys: Vec<&'static str> = Vec::with_capacity(LIMIT_KEYS.len() + kinds.len() + 4);
    each_metric_word(|word| keys.push(word));
    for &key in LIMIT_KEYS {
        keys.push(key);
        if key == PER_KEY {
            keys.extend_from_slice(&kinds);
        }
    }
    let mut kept = KEPT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if **kept != *keys {
        *kept = keys.leak();
    }
    *kept
}

/// Writes every metric name ([`each_metric_word`]) joined by `sep`.
fn write_metrics(f: &mut impl fmt::Write, sep: &str) -> fmt::Result {
    let mut written = Ok(());
    let mut first = true;
    each_metric_word(|word| {
        if written.is_err() {
            return;
        }
        if !first {
            written = f.write_str(sep);
        }
        first = false;
        if written.is_ok() {
            written = f.write_str(word);
        }
    });
    written
}

fn once<'de, A: MapAccess<'de>, T: Deserialize<'de>>(
    map: &mut A,
    slot: &mut Option<T>,
    key: &'static str,
) -> Result<(), A::Error> {
    if slot.is_some() {
        return Err(de::Error::duplicate_field(key));
    }
    *slot = Some(map.next_value()?);
    Ok(())
}

impl<'de> Deserialize<'de> for LimitCfg {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct LimitVisitor;

        impl<'de> Visitor<'de> for LimitVisitor {
            type Value = LimitCfg;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let (kind, set) = primary_scope();
                write!(
                    f,
                    "a limit map `{{ <metric>: <amount>, per: <window>, {kind}: <name> }}` where \
                     <metric> is one of "
                )?;
                write_metrics(f, "|")?;
                write!(
                    f,
                    " and <window> one of minute|hour|day|month|total (omit `per` for \
                     concurrent; `{kind}` is optional and scopes the limit to one {set}'s traffic)"
                )
            }

            fn visit_map<A>(self, mut map: A) -> Result<LimitCfg, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut metric: Option<(LimitMetric, u64)> = None;
                let mut per: Option<LimitWindow> = None;
                // The scope key the limit names (a declared scope kind) and the member set it names.
                let kinds = scope_kinds();
                let mut scope: Option<(&'static str, String)> = None;
                let mut on_exhaust: Option<OnExhaust> = None;
                let mut downgrade_to: Option<String> = None;
                let mut on_exhaustion: Option<OnExhaustion> = None;
                let mut id: Option<String> = None;
                let mut resource: Option<String> = None;
                let mut per_key: Option<bool> = None;
                let mut enforcement: Option<String> = None;
                let mut of: Option<String> = None;

                while let Some(key) = map.next_key::<String>()? {
                    if let Some(m) = LimitMetric::from_key(&key) {
                        if let Some((prev, _)) = metric {
                            return Err(de::Error::custom(format!(
                                "a limit takes exactly ONE metric key; found both '{}' and '{}'",
                                prev.as_str(),
                                m.as_str()
                            )));
                        }
                        metric = Some((m, map.next_value()?));
                        continue;
                    }
                    match key.as_str() {
                        PER_KEY => once(&mut map, &mut per, PER_KEY)?,
                        "on_exhaust" => once(&mut map, &mut on_exhaust, "on_exhaust")?,
                        "downgrade_to" => once(&mut map, &mut downgrade_to, "downgrade_to")?,
                        "on_exhaustion" => once(&mut map, &mut on_exhaustion, "on_exhaustion")?,
                        "id" => once(&mut map, &mut id, "id")?,
                        "upstream_resource" => once(&mut map, &mut resource, "upstream_resource")?,
                        "per_key" => once(&mut map, &mut per_key, "per_key")?,
                        "enforcement" => once(&mut map, &mut enforcement, "enforcement")?,
                        OF_KEY => once(&mut map, &mut of, OF_KEY)?,
                        other => {
                            let Some(kind) = kinds.iter().copied().find(|k| *k == other) else {
                                return Err(de::Error::unknown_field(other, limit_keys()));
                            };
                            if let Some((named, _)) = &scope {
                                return Err(if *named == kind {
                                    de::Error::duplicate_field(kind)
                                } else {
                                    de::Error::custom(format!(
                                        "a limit takes at most ONE scope key; found both '{named}' \
                                         and '{kind}'"
                                    ))
                                });
                            }
                            scope = Some((kind, map.next_value()?));
                        }
                    }
                }

                // The words the refusals below say for the scope: the limit's own scope kind and
                // its plane's member-set noun, else the first declared kind's.
                let (kind_word, set_word) = scope
                    .as_ref()
                    .map_or_else(primary_scope, |(kind, _)| (*kind, scope_words(kind).0));
                let named_set = scope.as_ref().map(|(_, set)| set.clone());
                let downgrade_to = downgrade_to.map(|to| ScopeRef::of(kind_word, to));
                let scope = scope.map(|(kind, set)| ScopeRef::of(kind, set));

                let Some((metric, amount)) = metric else {
                    let mut msg = String::from("a limit needs exactly one metric key (");
                    write_metrics(&mut msg, " | ").map_err(de::Error::custom)?;
                    msg.push(')');
                    return Err(de::Error::custom(msg));
                };

                // `of` names what a budget counts; beside any other metric it means nothing, so it
                // is refused rather than kept and ignored. The name is the registry's own text.
                let of = match of {
                    None => None,
                    Some(_) if metric != LimitMetric::Budget => {
                        return Err(de::Error::custom(format!(
                            "`of` names the unit a BUDGET counts (`{{ budget: <amount>, of: \
                             <unit>, per: <window> }}`); a `{}` limit does not take it",
                            metric.as_str()
                        )));
                    }
                    Some(name) => Some(
                        crate::governance::units::unit_name(&name)
                            .ok_or_else(|| unknown_unit::<A::Error>(&name))?,
                    ),
                };

                if id.is_some() || resource.is_some() || per_key.is_some() || enforcement.is_some()
                {
                    let (Some(id), Some(resource), Some(true), Some("process")) =
                        (id, resource, per_key, enforcement.as_deref())
                    else {
                        return Err(de::Error::custom("selected-resource limits require id, upstream_resource, per_key: true and enforcement: process together"));
                    };
                    let selected =
                        SelectedLimitCfg::parse(id, resource).map_err(de::Error::custom)?;
                    let row = LimitCfg {
                        metric,
                        amount,
                        per,
                        scope,
                        on_exhaust,
                        downgrade_to,
                        on_exhaustion,
                        selected: Some(selected),
                        of,
                    };
                    if !row.valid_selected_shape() {
                        return Err(de::Error::custom(format!("selected-resource limits require requests or a unit per minute and forbid {kind_word}, on_exhaust and downgrade_to")));
                    }
                    return Ok(row);
                }

                if metric == LimitMetric::Concurrent && scope.is_some() {
                    return Err(de::Error::custom(format!(
                        "`concurrent` is a per-group in-flight gauge and takes NO `{kind_word}:` \
                         qualifier; remove `{kind_word}`"
                    )));
                }

                if on_exhaust == Some(OnExhaust::Downgrade) && downgrade_to.is_none() {
                    return Err(de::Error::custom(format!(
                        "`on_exhaust: downgrade` requires `downgrade_to: <{set_word}>` - where should \
                         the exhausted traffic go?"
                    )));
                }
                if downgrade_to.is_some() && on_exhaust != Some(OnExhaust::Downgrade) {
                    return Err(de::Error::custom(
                        "`downgrade_to` only makes sense with `on_exhaust: downgrade`",
                    ));
                }
                if on_exhaust.is_some() && metric != LimitMetric::Budget {
                    return Err(de::Error::custom(format!(
                        "`on_exhaust` is a BUDGET-exhaustion behavior; a `{}` limit does not \
                         take it",
                        metric.as_str()
                    )));
                }
                if on_exhaustion.is_some() && metric != LimitMetric::Budget {
                    return Err(de::Error::custom(format!(
                        "`on_exhaustion` is what a dry BUDGET does to a live session or stream \
                         unit; a `{}` limit does not take it",
                        metric.as_str()
                    )));
                }
                if on_exhaust == Some(OnExhaust::Downgrade) && scope.is_none() {
                    return Err(de::Error::custom(format!(
                        "`on_exhaust: downgrade` requires a `{kind_word}:` scope on the limit - a \
                         GROUP-WIDE budget charges every {set_word}, so there is nowhere cheaper to \
                         send the traffic"
                    )));
                }
                if on_exhaust == Some(OnExhaust::Downgrade)
                    && downgrade_to.as_ref().map(|to| &to.value) == named_set.as_ref()
                {
                    return Err(de::Error::custom(format!(
                        "`downgrade_to` must name a DIFFERENT {set_word} than the limit's own `{kind_word}:`"
                    )));
                }
                match (metric, per) {
                    (LimitMetric::Concurrent, Some(_)) => Err(de::Error::custom(
                        "`concurrent` is an instantaneous in-flight cap and takes NO `per:` \
                         window; remove `per`",
                    )),
                    (LimitMetric::Concurrent, None) => Ok(LimitCfg {
                        metric,
                        amount,
                        per: None,
                        scope: None,
                        on_exhaust: None,
                        downgrade_to: None,
                        on_exhaustion: None,
                        selected: None,
                        of: None,
                    }),
                    (_, None) => Err(de::Error::custom(format!(
                        "a `{}` limit requires a `per:` window \
                         (minute | hour | day | month | total)",
                        metric.as_str()
                    ))),
                    (_, Some(window)) => Ok(LimitCfg {
                        metric,
                        amount,
                        per: Some(window),
                        scope,
                        on_exhaust,
                        downgrade_to,
                        on_exhaustion,
                        selected: None,
                        of,
                    }),
                }
            }
        }

        // `deserialize_any`, not `deserialize_map`: a non-map value reaches the visitor, whose refusal
        // names the limit grammar (1.5.5's expecting line), not the YAML library's own wording.
        deserializer.deserialize_any(LimitVisitor)
    }
}

impl Serialize for LimitCfg {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let len = 1
            + usize::from(self.of.is_some())
            + usize::from(self.per.is_some())
            + usize::from(self.scope.is_some())
            + usize::from(self.on_exhaust.is_some())
            + usize::from(self.downgrade_to.is_some())
            + usize::from(self.on_exhaustion.is_some())
            + 4 * usize::from(self.selected.is_some());
        let mut map = serializer.serialize_map(Some(len))?;
        map.serialize_entry(self.metric.as_str(), &self.amount)?;
        if let Some(unit) = self.of {
            map.serialize_entry(OF_KEY, unit)?;
        }
        if let Some(window) = self.per {
            map.serialize_entry(PER_KEY, window.as_str())?;
        }

        if let Some(scope) = &self.scope {
            map.serialize_entry(scope.kind.as_str(), &scope.value)?;
        }
        if let Some(on_exhaust) = self.on_exhaust {
            map.serialize_entry("on_exhaust", &on_exhaust)?;
        }
        if let Some(to) = &self.downgrade_to {
            map.serialize_entry("downgrade_to", &to.value)?;
        }
        if let Some(on_exhaustion) = self.on_exhaustion {
            map.serialize_entry("on_exhaustion", &on_exhaustion)?;
        }
        if let Some(selected) = &self.selected {
            map.serialize_entry("id", selected.id())?;
            map.serialize_entry("upstream_resource", &selected.selector())?;
            map.serialize_entry("per_key", &true)?;
            map.serialize_entry("enforcement", "process")?;
        }
        map.end()
    }
}

#[cfg(test)]
#[path = "tests/groups.rs"]
mod limit_grammar_tests;

#[cfg(test)]
#[path = "tests/group_limit_removed_keys.rs"]
mod group_limit_removed_keys;

#[cfg(test)]
#[path = "tests/group_limit_docs_truth.rs"]
mod group_limit_docs_truth;
