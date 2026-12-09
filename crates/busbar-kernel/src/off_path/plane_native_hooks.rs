// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::native_hook_bindings`' off-path code: a native seat's hook attachment tables,
//! resolved and frozen once per candidate configuration (the root's hook plan, before the seat's
//! driver is published), and their configuration refusals. A request only selects from the frozen
//! tables (`Bindings::select`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_plugin_sdk::kinds::hook::hook::{
    FB_WANTS_CONTENT, POINT_NOTIFY, POINT_REWRITE, POINT_ROUTE,
};

use crate::audit::amend::NodeAmendments;
use crate::config::hooks::HookRegistry;
use crate::config::HookStage;
use crate::config::{HookCfg, HookKind, PolicyOnError, RootCfg};
use crate::cost::CostBasis;
use crate::governance::GovState;
use crate::hooks::RequestedSignals;
use crate::plane_driver::native_hook_bindings::{
    Attached, Bindings, Bound, Calls, Chosen, Frozen, Inputs, MemberSetTable, OpenedHook,
    SeatPlane, SeatScope, Selections, WalkBinding, WalkPlan, WalkTables,
};
use crate::plane_driver::port_hooks::{Call, RouteCounters, Taps};

/// Resolve implicit strategy opens before S8, using only the actual seat's attachment roots and
/// member sets. `configured` maps configured hook names to admitted image identities; `words` includes
/// every admitted hook image, even those that have not been opened. The root opens each returned
/// instance with empty settings through normal schema, Needs and limit admission.
pub fn implicit_strategies(
    hooks: &HookRegistry,
    attachments: &[String],
    sets: &[&crate::config::member_sets::MemberSetCfg],
    configured: &BTreeMap<String, String>,
    words: &BTreeMap<String, Vec<Box<str>>>,
) -> Result<BTreeMap<String, String>, String> {
    let configured = hooks
        .keys()
        .map(|name| {
            configured
                .get(name)
                .map(|image| (name.as_str(), image.as_str()))
                .ok_or_else(|| {
                    format!("hook `{name}` has no admitted image for strategy resolution")
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let words = words
        .iter()
        .map(|(image, words)| (image.as_str(), words.iter().map(AsRef::as_ref).collect()))
        .collect::<Vec<_>>();
    let default = default_hook(hooks)?;
    let mut roots = attachments
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let mut strategies = BTreeSet::new();
    for set in sets {
        roots.extend(set.gates.iter().map(String::as_str));
        if let Some((name, _)) = inherited_ordering(set, hooks, default) {
            roots.insert(name);
        } else if let Some(word) = set.policy.native_name() {
            strategies.insert(word);
        }
    }
    for name in roots {
        let hook = hooks
            .get(name)
            .ok_or_else(|| format!("hook attachment `{name}` has no definition"))?;
        if hook.kind == HookKind::Tap {
            continue;
        }
        let mut seen = BTreeSet::from([name]);
        let mut current = hook.on_error();
        while crate::config::on_error_terminal(current).is_none() {
            if !seen.insert(current) {
                return Err(format!(
                    "hook attachment `{name}` has a fallback cycle at `{current}`"
                ));
            }
            let Some(fallback) = hooks.get(current) else {
                if hook.prompt.can_rewrite() {
                    return Err(format!(
                        "hook attachment `{name}` fallback `{current}` cannot serve rewrite point"
                    ));
                }
                strategies.insert(current);
                break;
            };
            if fallback.kind != HookKind::Gate {
                return Err(format!(
                    "hook attachment `{name}` fallback `{current}` is not a gate"
                ));
            }
            // An output gate screens output only; as a request-stage fallback it would run on the
            // wrong side of the request.
            if fallback.is_output_gate() {
                return Err(format!(
                    "hook attachment `{name}` fallback `{current}` is an output gate"
                ));
            }
            current = fallback.on_error();
        }
    }
    let mut implicit = BTreeMap::new();
    for word in strategies {
        let binding = crate::hooks::strategy::resolve_strategy(word, &configured, &words)
            .map_err(|why| why.to_string())?;
        if binding.implicit {
            // resolve_strategy has already proved exactly one admitted image declares this word.
            let image = words
                .iter()
                .find(|(_, declared)| declared.contains(&word))
                .map(|(image, _)| *image)
                .ok_or_else(|| format!("strategy `{word}` lost its admitted image"))?;
            implicit.insert(binding.instance.to_owned(), image.to_owned());
        }
    }
    Ok(implicit)
}

fn default_hook(hooks: &HookRegistry) -> Result<Option<&str>, String> {
    let defaults = hooks
        .iter()
        .filter(|(_, hook)| hook.default)
        .collect::<Vec<_>>();
    if defaults.len() > 1 {
        return Err(format!(
            "several default hook bindings: {}",
            defaults
                .iter()
                .map(|(name, _)| name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if let Some((name, hook)) = defaults.first() {
        if hook.kind != HookKind::Gate || hook.prompt.can_rewrite() {
            return Err(format!(
                "default hook attachment `{name}` cannot represent a base routing policy"
            ));
        }
    }
    Ok(defaults.first().map(|(name, _)| name.as_str()))
}

/// The section-level `hooks` list of the raw plane section `section` (one the kernel carries as
/// `(instance, block)` among the endpoint resources, with no typed grammar), or none when the
/// section is not carried raw or states no `hooks`. A `hooks` that is not a list of names is
/// refused (`resolve` refuses it first; a seat never binds a list it cannot read).
fn raw_section_hooks(cfg: &RootCfg, section: &str) -> Result<Vec<String>, String> {
    let listed = cfg
        .endpoint_resources
        .values()
        .filter_map(|resource| {
            resource.downcast_ref::<(&'static str, busbar_contract::yaml::Value)>()
        })
        .find(|(instance, _)| *instance == section)
        .and_then(|(_, written)| busbar_contract::yaml::ValueExt::get(written, "hooks"));
    match listed {
        None => Ok(Vec::new()),
        Some(listed) => {
            busbar_contract::yaml::from_value::<Vec<String>>(listed.clone()).map_err(|e| {
                format!(
                    "native seat `{section}`: `{section}.hooks:` must be a list of hook names: {e}"
                )
            })
        }
    }
}

impl WalkBinding {
    fn scope(&self) -> (&str, &str) {
        match self {
            Self::Registration { member_set, .. } => (member_set, ""),
            Self::NamedMemberSet { name, .. } => (name, name),
            Self::DirectMember { name } => ("", name),
            Self::Walk { key, .. } => (key, ""),
            Self::Pool { name, .. } => (name, ""),
        }
    }

    fn member_set(&self) -> Option<&crate::config::member_sets::MemberSetCfg> {
        match self {
            Self::Registration { config, .. } | Self::NamedMemberSet { config, .. } => Some(config),
            Self::Walk { config, .. } => config.as_ref(),
            Self::DirectMember { .. } | Self::Pool { .. } => None,
        }
    }

    /// The operator name this walk's counters carry.
    fn label(&self) -> &str {
        match self {
            Self::Walk { label, .. } => label,
            _ => self.scope().0,
        }
    }

    /// Whether this walk runs the configured member set `name`'s own attachments.
    fn walks_member_set(&self, name: &str) -> bool {
        match self {
            Self::Registration { member_set, .. } => member_set == name,
            Self::NamedMemberSet {
                name: member_set, ..
            } => member_set == name,
            Self::Walk {
                label,
                config: Some(_),
                ..
            } => label == name,
            Self::Walk { config: None, .. } | Self::DirectMember { .. } | Self::Pool { .. } => {
                false
            }
        }
    }

    /// Every walk of one seat's provider catalog, keyed as its egress walks them.
    fn catalog(plan: &crate::plane_driver::provider_catalog::CatalogPlan) -> Vec<Self> {
        use crate::plane_driver::provider_catalog::RouteKind;
        plan.member_sets()
            .iter()
            .map(|(key, set)| match &set.kind {
                RouteKind::NamedMemberSet(name) => Self::Walk {
                    key: key.clone(),
                    label: name.clone(),
                    config: Some(set.config.clone()),
                },
                RouteKind::DirectMember(name) => Self::Walk {
                    key: key.clone(),
                    label: name.clone(),
                    config: None,
                },
            })
            .collect()
    }
}

impl WalkPlan {
    pub fn new(
        global: Vec<String>,
        section: Vec<String>,
        walks: Vec<WalkBinding>,
    ) -> Result<Self, String> {
        let mut scopes = BTreeSet::new();
        for walk in &walks {
            let (member_set, container) = walk.scope();
            if member_set.is_empty() && container.is_empty() {
                return Err("native hook walk requires a nonempty configured name".into());
            }
            if !scopes.insert((member_set, container)) {
                return Err(format!(
                    "duplicate native hook walk member set `{member_set}` container `{container}`"
                ));
            }
        }
        Ok(Self {
            global,
            section,
            walks,
            registrations: BTreeMap::new(),
        })
    }

    /// HOOKS-ATTACH: whether any registration of the seat attaches its own list.
    fn pinned(&self) -> bool {
        self.registrations.values().any(|hooks| !hooks.is_empty())
    }

    /// Registration `name`'s own list (none for a name the seat does not register).
    fn own(&self, name: &str) -> &[String] {
        self.registrations.get(name).map_or(&[][..], Vec::as_slice)
    }

    /// The registrations a call on `walk` may be routed to: its members, and those of every set it
    /// falls back to. `None`: the registration walk, which routes to every registration of the seat.
    fn routed<'a>(&'a self, walk: &'a WalkBinding) -> Option<BTreeSet<&'a str>> {
        let mut routed = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let mut next = Some(walk);
        while let Some(walk) = next.take() {
            if !seen.insert(walk.label()) {
                break;
            }
            let fallback = match walk {
                WalkBinding::Registration { .. } => return None,
                WalkBinding::DirectMember { name } => {
                    routed.insert(name.as_str());
                    None
                }
                WalkBinding::Walk {
                    label,
                    config: None,
                    ..
                } => {
                    routed.insert(label.as_str());
                    None
                }
                WalkBinding::NamedMemberSet { config, .. }
                | WalkBinding::Walk {
                    config: Some(config),
                    ..
                } => {
                    routed.extend(config.members.iter().map(|member| member.name.as_str()));
                    match &config.on_exhausted {
                        Some(crate::config::OnExhaustedCfg::FallbackMemberSet(set)) => {
                            Some(set.as_str())
                        }
                        _ => None,
                    }
                }
                WalkBinding::Pool {
                    members, fallback, ..
                } => {
                    routed.extend(members.iter().map(String::as_str));
                    fallback.as_deref()
                }
            };
            next = fallback.and_then(|set| {
                self.walks.iter().find(|other| {
                    !matches!(other, WalkBinding::Registration { .. }) && other.label() == set
                })
            });
        }
        Some(routed)
    }

    /// The one list every registration in `routed` attaches: what a call on `walk` attaches before
    /// its member is picked. XC-F10: a member set (with the sets it falls back to) whose members'
    /// own lists differ is refused (BUSBAR-3112), since its hooks are decided before the walk picks
    /// which member serves the call.
    fn shared(&self, walk: &WalkBinding, routed: &BTreeSet<&str>) -> Result<&[String], String> {
        let mut lists = routed.iter().map(|member| (*member, self.own(member)));
        let Some((first, list)) = lists.next() else {
            return Ok(&[][..]);
        };
        if let Some((other, differs)) = lists.find(|(_, other)| *other != list) {
            return Err(crate::diagnostics::coded::config_hook_invalid(format!(
                "member set `{}` routes calls to registrations `{first}` and `{other}`, whose own \
                 `hooks:` lists differ ([{}] and [{}]). A member set's hooks are decided before \
                 its walk picks the member that serves the call, so every member of a set, and \
                 of each set it falls back to, must attach the same `hooks:` list: give them the \
                 same list, or take the differing registration out of the set",
                walk.label(),
                list.join(", "),
                differs.join(", ")
            ))
            .to_string());
        }
        Ok(list)
    }

    /// Refused at config load (XC-F10): a walk other than the registration walk whose registrations'
    /// own lists differ ([`Self::shared`]).
    /// Also refused: a list naming one hook twice; and, once a registration attaches a list, a
    /// registration named like the registration walk, since a call naming the whole walk
    /// (W_MEMBER) would select that one registration's list while the walk may pick any member.
    /// Lists compare in order (strict: the same names in another order are refused too).
    pub(crate) fn judge(&self) -> Result<(), String> {
        for (name, hooks) in &self.registrations {
            if let Some(twice) = hooks
                .iter()
                .enumerate()
                .find(|(at, hook)| hooks[..*at].contains(*hook))
                .map(|(_, hook)| hook)
            {
                return Err(crate::diagnostics::coded::config_hook_invalid(format!(
                    "registration `{name}`: `hooks:` names `{twice}` twice; name each hook once"
                ))
                .to_string());
            }
        }
        if self.pinned() {
            for walk in &self.walks {
                if let WalkBinding::Registration { member_set, .. } = walk {
                    if self.registrations.contains_key(member_set) {
                        return Err(crate::diagnostics::coded::config_hook_invalid(format!(
                            "registration `{member_set}` is named like its plane instance's own \
                             walk: once a registration attaches its own `hooks:` list, a call \
                             naming the walk could not be told from a call to that registration. \
                             Rename the registration"
                        ))
                        .to_string());
                    }
                }
            }
        }
        for walk in &self.walks {
            if let Some(routed) = self.routed(walk) {
                self.shared(walk, &routed)?;
            }
        }
        Ok(())
    }

    pub fn implicit_strategies(
        &self,
        hooks: &HookRegistry,
        configured: &BTreeMap<String, String>,
        words: &BTreeMap<String, Vec<Box<str>>>,
    ) -> Result<BTreeMap<String, String>, String> {
        let attachments = self
            .global
            .iter()
            .chain(&self.section)
            .chain(self.registrations.values().flatten())
            .cloned()
            .collect::<Vec<_>>();
        let sets = self
            .walks
            .iter()
            .filter_map(WalkBinding::member_set)
            .collect::<Vec<_>>();
        implicit_strategies(hooks, &attachments, &sets, configured, words)
    }

    /// Freeze only attachment policy. Expanded runtime use additionally requires the sealed
    /// admitted-request observer; these tables never reconstruct its key, charge chain or scope.
    /// `output`: the output document type the seat's plane states (D_OUTPUT_CONTENT_TYPE); `None` = it
    /// states none, and an output gate attached anywhere in these tables is refused.
    pub fn bind(
        &self,
        hooks: &HookRegistry,
        opened: &BTreeMap<String, OpenedHook>,
        words: &BTreeMap<String, Vec<Box<str>>>,
        output: Option<&str>,
    ) -> Result<WalkTables, String> {
        let calls = Calls {
            hooks,
            opened,
            words,
        };
        let default = default_hook(hooks)?;
        let global = Attached::build(&calls, &self.global, output)?;
        let section = Attached::build(&calls, &self.section, output)?;
        let pinned = self.pinned();
        let mut walks: BTreeMap<String, BTreeMap<String, MemberSetTable>> = BTreeMap::new();
        for walk in &self.walks {
            let (member_set, container) = walk.scope();
            // `extra`: the routed registration's own `hooks:` list, after the walk's gates; a name
            // the global or section list already attaches fires once, at its first position.
            let build = |container: &str, extra: &[String]| {
                let extra: Vec<String> = extra
                    .iter()
                    .filter(|name| !self.global.contains(*name) && !self.section.contains(*name))
                    .cloned()
                    .collect();
                MemberSetTable::build(
                    &calls,
                    walk.label(),
                    walk.member_set(),
                    &extra,
                    default,
                    [&global, &section],
                    output,
                )
                .map_err(|why| {
                    format!(
                        "native hook walk member set `{member_set}` container `{container}`: {why}"
                    )
                })
            };
            let routed = self.routed(walk);
            let shared = match &routed {
                Some(routed) => self.shared(walk, routed)?,
                None => &[][..],
            };
            let tables = walks.entry(member_set.to_owned()).or_default();
            if !pinned || !container.is_empty() {
                tables.insert(container.to_owned(), build(container, shared)?);
                continue;
            }
            // HOOKS-ATTACH (a registration attaches its own list): one table per registration the
            // walk may route a call to, that registration's list after the walk's attachments. A
            // member set's walk (every member attaching the one list, `shared`) is also selected
            // by a call naming no member or naming the set itself (W_MEMBER); the registration
            // walk routes to every registration, so a call on it naming none is refused.
            let members: Vec<&str> = match &routed {
                Some(routed) => {
                    tables.insert(String::new(), build("", shared)?);
                    tables.insert(walk.label().to_owned(), build(walk.label(), shared)?);
                    routed.iter().copied().collect()
                }
                None => self.registrations.keys().map(String::as_str).collect(),
            };
            for member in members {
                tables.insert(member.to_owned(), build(member, self.own(member))?);
            }
        }
        // A registration's list that no walk routes a call to would never run: refused, never inert.
        if pinned {
            let walked = |name: &str| {
                self.walks
                    .iter()
                    .any(|walk| self.routed(walk).is_none_or(|routed| routed.contains(name)))
            };
            if let Some((name, _)) = self
                .registrations
                .iter()
                .find(|(name, hooks)| !hooks.is_empty() && !walked(name.as_str()))
            {
                return Err(format!(
                    "native hook registration `{name}` attaches its own `hooks:` list, but no walk \
                     of the seat routes a call to it"
                ));
            }
        }
        // What every request asks of the frozen tables, decided once here.
        let sets = || walks.values().flat_map(BTreeMap::values);
        let active = global.active() || section.active() || sets().any(MemberSetTable::active);
        let enforcing =
            global.enforcing() || section.enforcing() || sets().any(MemberSetTable::enforcing);
        let screening = !global.outputs.is_empty()
            || !section.outputs.is_empty()
            || sets().any(|set| !set.attached.outputs.is_empty());
        Ok(WalkTables {
            global,
            section,
            walks,
            active,
            enforcing,
            screening,
            pinned,
        })
    }
}

impl Inputs {
    /// The seat `section`'s inputs over the walks its egress runs: the registration `member_set` named
    /// like the seat and every member set and direct member of the seat's own provider catalog (the one
    /// this candidate configuration resolved, retained by its read), each walked under the key its
    /// far end reports for a unit's scope.
    pub fn capture(
        cfg: &RootCfg,
        section: String,
        member_set: Option<String>,
    ) -> Result<Self, String> {
        let catalog = cfg
            .grammar
            .provider_catalogs()
            .and_then(|catalogs| catalogs.get(section.as_str()));
        Self::capture_walking(cfg, section, member_set, catalog)
    }

    /// [`Self::capture`] over an explicit provider `catalog` for the seat (`None`: the seat walks
    /// no catalog member set).
    pub fn capture_walking(
        cfg: &RootCfg,
        section: String,
        member_set: Option<String>,
        catalog: Option<&crate::plane_driver::provider_catalog::CatalogPlan>,
    ) -> Result<Self, String> {
        if catalog.is_some_and(|plan| plan.instance != section) {
            return Err(format!(
                "native seat `{section}` was handed another plane instance's catalog"
            ));
        }
        if section.is_empty() || member_set.as_ref().is_some_and(String::is_empty) {
            return Err(
                "native hook seat requires nonempty configured section and member set names".into(),
            );
        }
        let section_cfg = cfg
            .plane_defs
            .get(section.as_str())
            .map(|s| s.container_gates());
        // HOOKS-ATTACH: every registration of the seat with its own `hooks:` list: those at the
        // registration pointers its plane declares (`tools.servers.<s>.hooks`,
        // `agents.agents.<a>.hooks`, lifted off by the read) and its top-level registrations.
        let mut registrations = cfg
            .min3
            .registration_hooks
            .get(section.as_str())
            .cloned()
            .unwrap_or_default();
        for (registration, hooks) in section_cfg.iter().flat_map(|gates| gates.containers.iter()) {
            let held = registrations.entry(registration.clone()).or_default();
            if hooks.is_empty() {
                continue;
            }
            if !held.is_empty() && held.as_slice() != hooks.as_slice() {
                return Err(format!(
                    "native seat `{section}`: registration `{registration}` states two `hooks:` lists"
                ));
            }
            held.clone_from(hooks);
        }
        // A typed plane section states its section-level `hooks` itself; a section the kernel
        // carries raw (e.g. the declared root term's member-set block, where a 1.5.5 all-member-sets
        // section-level hooks gate now lives) states them as its top-level `hooks` list, judged by
        // `resolve` like the typed one.
        let section_names = match &section_cfg {
            Some(section_cfg) => section_cfg.section_hooks.clone(),
            None => raw_section_hooks(cfg, &section)?,
        };
        // The registration member set's configuration is the seat catalog's member set of that name, if the
        // plane configures one (ROOT-TERM-CUT: a plane's member sets are its own); else the default.
        let walks = member_set
            .as_ref()
            .map(|member_set| WalkBinding::Registration {
                member_set: member_set.clone(),
                config: catalog
                    .and_then(|plan| {
                        plan.member_sets().values().find(|walked| {
                            matches!(&walked.kind, crate::plane_driver::provider_catalog::RouteKind::NamedMemberSet(name) if name == member_set)
                        })
                    })
                    .map(|walked| walked.config.clone())
                    .unwrap_or_default(),
            })
            .into_iter()
            .chain(catalog.map(WalkBinding::catalog).unwrap_or_default())
            .collect();
        let mut plan = WalkPlan::new(cfg.global_hooks.clone(), section_names, walks)?;
        plan.registrations = registrations;
        plan.judge()
            .map_err(|why| format!("native seat `{section}`: {why}"))?;
        Ok(Self {
            unread_output: cfg
                .min3
                .route_unread_output
                .get(section.as_str())
                .cloned()
                .unwrap_or_default(),
            section,
            member_set,
            plan,
            hooks: cfg.hooks.clone(),
            groups: cfg.groups.clone(),
        })
    }

    /// XC-F10 / HOOKS-ATTACH: the seat's section member sets (`tools.pools`, `agents.pools`), each
    /// `(name, members, fallback)`, walked under its own name. A call on one attaches the global
    /// and section lists and the one `hooks:` list its members share. A set whose members (with
    /// those of the sets it falls back to) attach differing lists is refused here (BUSBAR-3112),
    /// failing the boot or the apply.
    ///
    /// # Errors
    /// A set walked twice, or one whose registrations' lists differ.
    pub fn walk_section_pools<'a>(
        &mut self,
        pools: impl IntoIterator<Item = (&'a str, &'a [String], Option<&'a str>)>,
    ) -> Result<(), String> {
        for (name, members, fallback) in pools {
            if self
                .plan
                .walks
                .iter()
                .any(|walk| walk.scope() == (name, ""))
            {
                return Err(format!(
                    "native seat `{}`: section member set `{name}` is walked twice",
                    self.section
                ));
            }
            self.plan.walks.push(WalkBinding::Pool {
                name: name.to_owned(),
                members: members.to_vec(),
                fallback: fallback.map(str::to_owned),
            });
        }
        self.plan
            .judge()
            .map_err(|why| format!("native seat `{}`: {why}", self.section))
    }

    /// The implicit strategy instances this seat's walks need opened before it binds (instance name
    /// = the strategy word, to the admitted image declaring it): the free `implicit_strategies` over this
    /// seat's attachment roots and member sets. `configured` maps each configured hook name to its
    /// admitted image identity; `words` holds every admitted hook image's declared words.
    pub fn implicit_strategies(
        &self,
        configured: &BTreeMap<String, String>,
        words: &BTreeMap<String, Vec<Box<str>>>,
    ) -> Result<BTreeMap<String, String>, String> {
        self.plan
            .implicit_strategies(&self.hooks, configured, words)
            .map_err(|why| format!("native seat `{}`: {why}", self.section))
    }

    /// Whether this seat walks the configured member set `name` with that member set's own attachments.
    pub fn walks_member_set(&self, name: &str) -> bool {
        self.plan
            .walks
            .iter()
            .any(|walk| walk.walks_member_set(name))
    }

    /// Whether this seat's plan attaches any hook to its routes, judged from configuration alone, before any
    /// port opens: a global or section attachment, or a walked member set's own gates or ordering strategy (one
    /// it names, a built-in one, or the `default: true` gate a set naming none inherits). These are the
    /// attachments that make the bound tables active ([`Bindings::active`]).
    pub fn attaches_hooks(&self) -> bool {
        if !self.plan.global.is_empty() || !self.plan.section.is_empty() || self.plan.pinned() {
            return true;
        }
        let default = default_hook(&self.hooks).ok().flatten();
        self.plan
            .walks
            .iter()
            .filter_map(WalkBinding::member_set)
            .any(|set| {
                !set.gates.is_empty()
                    || set.policy.native_name().is_some()
                    || inherited_ordering(set, &self.hooks, default).is_some()
            })
    }

    /// `plane`: the seat plane's admitted routes and the output document type it states (a bare route list:
    /// a plane that states no output).
    pub fn bind<'p>(
        &self,
        plane: impl Into<SeatPlane<'p>>,
        opened: &BTreeMap<String, OpenedHook>,
        words: &BTreeMap<String, Vec<Box<str>>>,
        governance: Arc<GovState>,
        cost: Arc<CostBasis>,
        amendments: Arc<NodeAmendments>,
    ) -> Result<Bindings, String> {
        let SeatPlane { routes, output } = plane.into();
        let tables = self
            .plan
            .bind(&self.hooks, opened, words, output)
            .map_err(|why| format!("native seat `{}`: {why}", self.section))?;
        if tables.active() && routes.is_empty() {
            return Err(format!(
                "native seat `{}` has hook attachments but no admitted routes",
                self.section
            ));
        }
        if routes.iter().copied().collect::<BTreeSet<_>>().len() != routes.len() {
            return Err(format!(
                "native seat `{}` has duplicate admitted route ids",
                self.section
            ));
        }
        let selections = tables.freeze(&self.groups).map_err(str::to_owned)?;
        Ok(Bindings {
            unread_output: self.unread_output.clone(),
            billing_member_set: format!("{}{}", self.section, crate::governance::PLANE_LANE_SEP),
            scope: SeatScope {
                section: self.section.clone(),
                routes,
                member_set: self.member_set.clone(),
            },
            tables,
            selections,
            governance,
            cost,
            amendments,
        })
    }
}

impl Bindings {
    pub fn build(
        cfg: &RootCfg,
        scope: SeatScope,
        opened: &BTreeMap<String, OpenedHook>,
        words: &BTreeMap<String, Vec<Box<str>>>,
        governance: Arc<GovState>,
        cost: Arc<CostBasis>,
        amendments: Arc<NodeAmendments>,
    ) -> Result<Self, String> {
        Inputs::capture(cfg, scope.section, scope.member_set)?.bind(
            scope.routes,
            opened,
            words,
            governance,
            cost,
            amendments,
        )
    }
}

impl Calls<'_> {
    fn port(&self, name: &str, point: u32) -> Result<&OpenedHook, String> {
        let opened = self
            .opened
            .get(name)
            .ok_or_else(|| format!("hook attachment `{name}` has no opened native port"))?;
        if opened.port.points() & (1 << point) == 0 {
            return Err(format!(
                "hook attachment `{name}` does not declare native point {point}"
            ));
        }
        if opened.timeout.is_zero() {
            return Err(format!(
                "hook attachment `{name}` has no bounded native call budget"
            ));
        }
        Ok(opened)
    }

    fn one(&self, name: &str, hook: &HookCfg, point: u32) -> Result<Call, String> {
        let opened = self.port(name, point)?;
        if point == POINT_REWRITE
            && (!hook.prompt.can_rewrite() || opened.port.facts() & FB_WANTS_CONTENT == 0)
        {
            return Err(format!(
                "hook attachment `{name}` cannot represent the granted rewrite"
            ));
        }
        // Every catalog signal a hook may declare has a native encoding: the three opt-in
        // candidate signals (error rate, breaker state, p95) are shown only to a call that
        // requested them (port_hooks::call), so a 1.5.5 hook declaring any of them binds.
        let mut signals = RequestedSignals::default();
        for &signal in &hook.signals {
            signals.insert(signal);
        }
        Ok(Call {
            name: Arc::from(name),
            port: opened.port.clone(),
            timeout: policy_timeout(hook.timeout_ms).min(opened.timeout),
            output_window: hook.output_window(),
            prompt: hook.prompt,
            user: hook.user,
            signals,
            on_error: PolicyOnError::Weighted,
            on_empty: gate_on_empty(hook),
            fallbacks: Vec::new(),
            strategy: None,
            child_dispatch: hook.child_dispatch.clone().map(Arc::new),
            meter: Default::default(),
        })
    }

    pub(crate) fn named(&self, name: &str, point: u32) -> Result<Arc<Call>, String> {
        let hook = self
            .hooks
            .get(name)
            .ok_or_else(|| format!("hook attachment `{name}` has no definition"))?;
        let mut call = self.one(name, hook, point)?;
        // Taps cannot affect control flow; their configured error disposition is never invoked.
        if hook.kind == HookKind::Tap {
            return Ok(Arc::new(call));
        }
        let mut seen = BTreeSet::from([name]);
        let mut current = hook.on_error();
        loop {
            if let Some(terminal) = crate::config::on_error_terminal(current) {
                call.on_error = terminal;
                return Ok(Arc::new(call));
            }
            if !seen.insert(current) {
                return Err(format!(
                    "hook attachment `{name}` has a fallback cycle at `{current}`"
                ));
            }
            let Some(fallback) = self.hooks.get(current) else {
                if point != POINT_ROUTE {
                    return Err(format!(
                        "hook attachment `{name}` fallback `{current}` cannot serve rewrite point"
                    ));
                }
                let strategy = self
                    .strategy(current)
                    .map_err(|e| format!("hook attachment `{name}` fallback `{current}`: {e}"))?;
                call.fallbacks.push(strategy);
                return Ok(Arc::new(call));
            };
            if fallback.kind != HookKind::Gate {
                return Err(format!(
                    "hook attachment `{name}` fallback `{current}` is not a gate"
                ));
            }
            // An output gate screens output only; as a request-stage fallback it would run on the
            // wrong side of the request.
            if fallback.is_output_gate() {
                return Err(format!(
                    "hook attachment `{name}` fallback `{current}` is an output gate"
                ));
            }
            call.fallbacks
                .push(Arc::new(self.one(current, fallback, point)?));
            current = fallback.on_error();
        }
    }

    pub(crate) fn strategy(&self, word: &str) -> Result<Arc<Call>, String> {
        let configured = self
            .hooks
            .keys()
            .map(|name| {
                self.opened
                    .get(name)
                    .map(|opened| (name.as_str(), opened.image.as_ref()))
                    .ok_or_else(|| {
                        format!("hook `{name}` has no opened native port for strategy resolution")
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let words = self
            .words
            .iter()
            .map(|(image, words)| (image.as_str(), words.iter().map(AsRef::as_ref).collect()))
            .collect::<Vec<_>>();
        let binding = crate::hooks::strategy::resolve_strategy(word, &configured, &words)
            .map_err(|e| e.to_string())?;
        let opened = self.port(binding.instance, POINT_ROUTE)?;
        if !opened.words.iter().any(|w| w.as_ref() == word)
            || !self
                .words
                .get(opened.image.as_ref())
                .is_some_and(|ws| ws.iter().any(|w| w.as_ref() == word))
        {
            return Err(format!(
                "strategy `{word}` opened instance `{}` does not carry its admitted word",
                binding.instance
            ));
        }
        let mut signals = RequestedSignals::default();
        signals.insert(crate::hooks::Signal::CandidateRouteCost);
        Ok(Arc::new(Call {
            name: Arc::from(binding.instance),
            port: opened.port.clone(),
            timeout: opened.timeout,
            output_window: crate::config::DEFAULT_OUTPUT_WINDOW_BYTES,
            prompt: crate::config::PromptAccess::No,
            user: crate::config::UserAccess::No,
            signals,
            on_error: PolicyOnError::Weighted,
            on_empty: PolicyOnError::Reject,
            fallbacks: Vec::new(),
            strategy: Some(Arc::from(word)),
            child_dispatch: self
                .hooks
                .get(binding.instance)
                .and_then(|hook| hook.child_dispatch.clone())
                .map(Arc::new),
            meter: Default::default(),
        }))
    }
}

impl Bound {
    fn new(call: Arc<Call>, hook: Option<&HookCfg>, hooks: &HookRegistry) -> Self {
        let fallback_groups = call
            .fallbacks
            .iter()
            .map(|f| {
                hooks
                    .get(f.name.as_ref())
                    .map_or_else(Vec::new, |h| h.groups.clone())
            })
            .collect();
        Self {
            call,
            priority: hook.map_or(0, |h| h.priority),
            groups: hook.map_or_else(Vec::new, |h| h.groups.clone()),
            fallback_groups,
        }
    }
}

impl Attached {
    /// `output`: the type of the output document the plane serving these attachments states
    /// (D_OUTPUT_CONTENT_TYPE); `None` = it states none.
    fn build(calls: &Calls<'_>, names: &[String], output: Option<&str>) -> Result<Self, String> {
        let mut out = Self::default();
        // Validate every named attachment before role filtering; an unrepresentable name cannot
        // vanish through the legacy filter_map helpers.
        for name in names {
            let Some(hook) = calls.hooks.get(name) else {
                return Err(format!("hook attachment `{name}` has no definition"));
            };
            // An output gate screens what the upstream answered, which only a plane that states
            // its output can hand core; where it states none, attaching one is refused here rather
            // than bound as a request-stage gate or left inert (docs/hooks.md "Output gates").
            if hook.is_output_gate() && output.is_none() {
                return Err(format!(
                    "hook attachment `{name}` is an output gate, and the plane serving this scope \
                     does not state its output: an output gate cannot be attached here"
                ));
            }
        }
        // An output gate decides at POINT_ROUTE, as a request gate does, but on the unit's answer.
        for name in names {
            let Some(hook) = calls.hooks.get(name).filter(|hook| hook.is_output_gate()) else {
                continue;
            };
            out.outputs.push(Bound::new(
                calls.named(name, POINT_ROUTE)?,
                Some(hook),
                calls.hooks,
            ));
        }
        for (name, hook) in decision_definitions(calls.hooks, names) {
            out.gates.push(Bound::new(
                calls.named(name, POINT_ROUTE)?,
                Some(hook),
                calls.hooks,
            ));
        }
        for (name, hook) in rewrite_definitions(calls.hooks, names, |_, h| {
            h.prompt.can_rewrite() && !h.is_output_gate()
        }) {
            out.rewrites.push(Bound::new(
                calls.named(name, POINT_REWRITE)?,
                Some(hook),
                calls.hooks,
            ));
        }
        for &stage in crate::config::hooks::CORE_HOOK_PHASES {
            for (name, hook) in tap_definitions(calls.hooks, names, stage) {
                if hook.prompt.can_rewrite() {
                    return Err(format!(
                        "tap attachment `{name}` cannot receive a rewrite grant"
                    ));
                }
                out.taps.push((
                    stage,
                    Bound::new(calls.named(name, POINT_NOTIFY)?, Some(hook), calls.hooks),
                ));
            }
        }
        out.gates.sort_by_key(|b| b.priority);
        out.rewrites.sort_by_key(|b| b.priority);
        out.taps.sort_by_key(|(_, b)| b.priority);
        out.outputs.sort_by_key(|b| b.priority);
        Ok(out)
    }

    fn active(&self) -> bool {
        self.enforcing() || !self.taps.is_empty() || !self.outputs.is_empty()
    }

    fn enforcing(&self) -> bool {
        !self.rewrites.is_empty() || !self.gates.is_empty()
    }
}

impl MemberSetTable {
    /// `outer`: the global and section attachments, which decide this walk beside its own. `extra`:
    /// the routed registration's own `hooks:` list, attached after the walk's own gates, each name
    /// once (HOOKS-ATTACH).
    fn build(
        calls: &Calls<'_>,
        label: &str,
        set: Option<&crate::config::member_sets::MemberSetCfg>,
        extra: &[String],
        default: Option<&str>,
        outer: [&Attached; 2],
        output: Option<&str>,
    ) -> Result<Self, String> {
        let policy = if let Some(set) = set {
            if let Some((name, hook)) = inherited_ordering(set, calls.hooks, default) {
                Some(Bound::new(
                    calls.named(name, POINT_ROUTE)?,
                    Some(hook),
                    calls.hooks,
                ))
            } else if let Some(word) = set.policy.native_name() {
                Some(Bound::new(calls.strategy(word)?, None, calls.hooks))
            } else {
                None
            }
        } else {
            None
        };
        let own = set.map_or(&[][..], |p| p.gates.as_slice());
        let names: Vec<String> = own
            .iter()
            .chain(extra.iter().filter(|name| !own.contains(*name)))
            .cloned()
            .collect();
        let attached = Attached::build(calls, &names, output)?;
        let counters = set.map(|_| {
            let deciding = outer
                .into_iter()
                .chain([&attached])
                .flat_map(|a| a.rewrites.iter().chain(&a.gates))
                .chain(&policy)
                .map(|bound| &bound.call);
            Arc::new(RouteCounters::bind(label, deciding))
        });
        Ok(Self {
            attached,
            policy,
            counters,
        })
    }

    fn active(&self) -> bool {
        self.attached.active() || self.policy.is_some()
    }

    fn enforcing(&self) -> bool {
        self.attached.enforcing() || self.policy.is_some()
    }
}

fn policy_timeout(timeout_ms: u64) -> std::time::Duration {
    let ms = if timeout_ms == 0 {
        crate::limits::default_policy_timeout_ms()
    } else {
        timeout_ms
    };
    std::time::Duration::from_millis(ms)
}

fn inherited_ordering<'a>(
    cfg: &crate::config::member_sets::MemberSetCfg,
    hooks: &'a crate::config::hooks::HookRegistry,
    default_hook: Option<&'a str>,
) -> Option<(&'a str, &'a crate::config::HookCfg)> {
    if cfg.base_named {
        return None;
    }
    let name = default_hook?;
    let hook = hooks.get(name)?;
    if hook.kind == crate::config::HookKind::Gate && !hook.prompt.can_rewrite() {
        return Some((name, hook));
    }
    tracing::warn!(hook = %name,
        "`default: true` hook is not a decision gate; ignored as the base ordering \
         (the compiled-in weighted backstop applies)");
    None
}

fn decision_definitions<'a>(
    hooks: &'a crate::config::hooks::HookRegistry,
    names: &'a [String],
) -> Vec<(&'a str, &'a crate::config::HookCfg)> {
    names
        .iter()
        .filter_map(|name| {
            let hook = hooks.get(name)?;
            // An output gate decides on the answer only (`Attached::outputs`), never on the request.
            (hook.kind == crate::config::HookKind::Gate
                && !hook.prompt.can_rewrite()
                && !hook.is_output_gate())
            .then_some((name.as_str(), hook))
        })
        .collect()
}

fn tap_definitions<'a>(
    hooks: &'a crate::config::hooks::HookRegistry,
    names: &'a [String],
    stage: crate::config::HookStage,
) -> Vec<(&'a str, &'a crate::config::HookCfg)> {
    names
        .iter()
        .filter_map(|name| {
            let hook = hooks.get(name)?;
            (hook.kind == crate::config::HookKind::Tap && hook.fires_at_stage(stage))
                .then_some((name.as_str(), hook))
        })
        .collect()
}

fn rewrite_definitions<'a>(
    hooks: &'a crate::config::hooks::HookRegistry,
    names: &'a [String],
    mut admitted: impl FnMut(&str, &crate::config::HookCfg) -> bool,
) -> Vec<(&'a str, &'a crate::config::HookCfg)> {
    names
        .iter()
        .filter_map(|name| {
            let hook = hooks.get(name)?;
            (hook.kind == crate::config::HookKind::Gate && admitted(name, hook))
                .then_some((name.as_str(), hook))
        })
        .collect()
}

fn gate_on_empty(hook: &crate::config::HookCfg) -> crate::config::PolicyOnError {
    hook.on_empty
        .clone()
        .unwrap_or(crate::config::PolicyOnError::Reject)
}

impl Bound {
    /// This attachment's call as caller `group` runs it: `None` when the group may not run it, its fallbacks
    /// narrowed to the ones the group may run.
    fn select(
        &self,
        group: Option<&str>,
        tree: &BTreeMap<String, crate::config::groups::GroupCfg>,
    ) -> Option<Arc<Call>> {
        let allowed = |groups: &[String]| crate::config::caller_in_hook_groups(group, groups, tree);
        if !allowed(&self.groups) {
            return None;
        }
        if self.fallback_groups.iter().all(|groups| allowed(groups)) {
            return Some(self.call.clone());
        }
        let c = &self.call;
        Some(Arc::new(Call {
            name: c.name.clone(),
            port: c.port.clone(),
            timeout: c.timeout,
            output_window: c.output_window,
            prompt: c.prompt,
            user: c.user,
            signals: c.signals,
            on_error: c.on_error.clone(),
            on_empty: c.on_empty.clone(),
            strategy: c.strategy.clone(),
            child_dispatch: c.child_dispatch.clone(),
            meter: Default::default(),
            fallbacks: c
                .fallbacks
                .iter()
                .zip(&self.fallback_groups)
                .filter(|(_, groups)| allowed(groups))
                .map(|(call, _)| call.clone())
                .collect(),
        }))
    }

    /// Every group name this attachment and its fallbacks admit by name.
    fn group_names<'a>(&'a self, names: &mut BTreeSet<&'a str>) {
        names.extend(self.groups.iter().map(String::as_str));
        names.extend(self.fallback_groups.iter().flatten().map(String::as_str));
    }
}

impl Attached {
    fn group_names<'a>(&'a self, names: &mut BTreeSet<&'a str>) {
        for bound in self.rewrites.iter().chain(&self.gates) {
            bound.group_names(names);
        }
        for (_, bound) in &self.taps {
            bound.group_names(names);
        }
        for bound in &self.outputs {
            bound.group_names(names);
        }
    }
}

impl WalkTables {
    /// What caller `group` selects in the scope (`member_set`, `container`): the global, section and walk attachments it
    /// may run, gates in priority order, and the walk's policy and counters.
    pub(crate) fn select_scope(
        &self,
        group: Option<&str>,
        tree: &BTreeMap<String, crate::config::groups::GroupCfg>,
        member_set: &str,
        container: &str,
    ) -> Result<Chosen, &'static str> {
        let selected = if member_set.is_empty() && container.is_empty() {
            None
        } else {
            Some(
                self.walks
                    .get(member_set)
                    .and_then(|walks| walks.get(container))
                    .ok_or("native hook scope is outside the configured walk")?,
            )
        };
        let mut rewrites = Vec::new();
        let mut gates = Vec::new();
        let mut request = Vec::new();
        let mut candidate = Vec::new();
        let mut routing = Vec::new();
        let mut response = Vec::new();
        let mut output = Vec::new();
        for attached in [&self.global, &self.section]
            .into_iter()
            .chain(selected.map(|set| &set.attached))
        {
            rewrites.extend(
                attached
                    .rewrites
                    .iter()
                    .filter_map(|b| b.select(group, tree)),
            );
            gates.extend(
                attached
                    .gates
                    .iter()
                    .filter_map(|b| b.select(group, tree).map(|c| (b.priority, c))),
            );
            output.extend(
                attached
                    .outputs
                    .iter()
                    .filter_map(|b| b.select(group, tree).map(|c| (b.priority, c))),
            );
            for (stage, b) in &attached.taps {
                let Some(call) = b.select(group, tree) else {
                    continue;
                };
                match stage {
                    HookStage::Request => &mut request,
                    HookStage::Candidate => &mut candidate,
                    HookStage::Routing => &mut routing,
                    HookStage::Response => &mut response,
                    // Taps bind at the core stages only (`Attached::build`): `output` is a gate stage.
                    HookStage::Output => continue,
                }
                .push(call);
            }
        }
        gates.sort_by_key(|(priority, _)| *priority);
        output.sort_by_key(|(priority, _)| *priority);
        Ok(Chosen {
            rewrites: rewrites.into(),
            gates: gates.into_iter().map(|(_, c)| c).collect(),
            taps: Taps {
                request: request.into(),
                candidate: candidate.into(),
                routing: routing.into(),
                response: response.into(),
            },
            policy: selected
                .and_then(|set| set.policy.as_ref())
                .and_then(|b| b.select(group, tree)),
            counters: selected.and_then(|set| set.counters.clone()),
            output: output.into_iter().map(|(_, c)| c).collect(),
        })
    }

    /// Every caller group's selection in every scope, under the group `tree`: what a request then only looks up.
    pub(crate) fn freeze(
        &self,
        tree: &BTreeMap<String, crate::config::groups::GroupCfg>,
    ) -> Result<Selections, &'static str> {
        // A group the tree does not hold and no attachment names selects as any other such group does.
        let mut names: BTreeSet<&str> = tree.keys().map(String::as_str).collect();
        self.global.group_names(&mut names);
        self.section.group_names(&mut names);
        for table in self.walks.values().flat_map(BTreeMap::values) {
            table.attached.group_names(&mut names);
            if let Some(policy) = &table.policy {
                policy.group_names(&mut names);
            }
        }
        let freeze = |member_set: &str, container: &str| -> Result<Frozen, &'static str> {
            let other = (0u32..)
                .map(|n| format!("\u{1f}other-{n}"))
                .find(|name| !names.contains(name.as_str()))
                .unwrap_or_default();
            Ok(Frozen {
                none: self.select_scope(None, tree, member_set, container)?,
                named: names
                    .iter()
                    .map(|name| {
                        Ok((
                            (*name).to_owned(),
                            self.select_scope(Some(name), tree, member_set, container)?,
                        ))
                    })
                    .collect::<Result<_, &'static str>>()?,
                other: self.select_scope(Some(&other), tree, member_set, container)?,
            })
        };
        let mut walks: BTreeMap<String, BTreeMap<String, Frozen>> = BTreeMap::new();
        for (member_set, containers) in &self.walks {
            for container in containers.keys() {
                walks
                    .entry(member_set.clone())
                    .or_default()
                    .insert(container.clone(), freeze(member_set, container)?);
            }
        }
        Ok(Selections {
            unscoped: freeze("", "")?,
            walks,
        })
    }
}
