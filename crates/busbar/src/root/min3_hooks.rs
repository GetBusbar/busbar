// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native hook inputs are opened in the typed plan and frozen before a plane driver is shared.
use super::*;
use busbar_kernel::plane_driver::native_hook_bindings::{Inputs, OpenedHook, SeatPlane};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
#[path = "tests/min3_hook_plan.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/call_budget.rs"]
mod call_budget_tests;

/// Configuration captured before App construction consumes the candidate RootCfg.
pub(crate) struct Plan {
    inputs: BTreeMap<String, Inputs>,
    /// The hooks whose reject MESSAGE the operator shows the caller (`hooks.<name>.expose_message`).
    exposed: BTreeSet<String>,
    /// Whether a hook declares the p95 head time ([`Self::samples_head_times`]).
    samples_head_times: bool,
}

impl Plan {
    pub(crate) fn capture(cfg: &RootCfg, instances: &[Configured]) -> Result<Self, String> {
        Self::capture_over(
            cfg,
            cfg.grammar.provider_catalogs().map(|catalogs| &**catalogs),
            instances,
        )
    }

    /// [`Self::capture`], each seat also walking its plane section's member sets (`tools.pools`,
    /// `agents.pools`; [`crate::root::plane_seats::section_groups`]) under their own names. A set
    /// whose members attach differing `hooks:` lists refuses the configuration (XC-F10,
    /// `Inputs::walk_section_pools`).
    pub(crate) fn capture_pooled(
        cfg: &RootCfg,
        instances: &[Configured],
        pools: &crate::root::plane_seats::SectionGroupsByInstance,
    ) -> Result<Self, String> {
        let mut plan = Self::capture(cfg, instances)?;
        for (instance, inputs) in &mut plan.inputs {
            let Some(sets) = pools.get(instance) else {
                continue;
            };
            inputs.walk_section_pools(sets.iter().map(|(name, set)| {
                (
                    name.as_str(),
                    set.group.members.as_slice(),
                    set.group.fallback.as_deref(),
                )
            }))?;
        }
        Ok(plan)
    }

    /// [`Self::capture`] over the provider `catalogs` this configuration resolved (`None`: no plane
    /// keeps provider-backed members).
    fn capture_over(
        cfg: &RootCfg,
        catalogs: Option<&busbar_kernel::plane_driver::provider_catalog::ProviderCatalogs>,
        instances: &[Configured],
    ) -> Result<Self, String> {
        let mut inputs = BTreeMap::new();
        for instance in instances.iter().filter(|one| one.kind == KindCode::Plane) {
            let name = &instance.name;
            if inputs.contains_key(name) {
                return Err(format!("native hook plan repeats plane `{name}`"));
            }
            inputs.insert(
                name.clone(),
                Inputs::capture_walking(
                    cfg,
                    name.clone(),
                    Some(name.clone()),
                    catalogs.and_then(|catalogs| catalogs.get(name.as_str())),
                )?,
            );
        }
        // A member group attachment cannot disappear because no native seat walks that group: every
        // member group of a plane's provider catalog is the plane's own, so that plane's seat must run its hooks.
        for (instance, plan) in catalogs.into_iter().flat_map(|catalogs| catalogs.iter()) {
            for group in plan.member_sets().values() {
                let busbar_kernel::plane_driver::provider_catalog::RouteKind::NamedMemberSet(name) =
                    &group.kind
                else {
                    continue;
                };
                if (!group.config.gates.is_empty() || group.config.policy.native_name().is_some())
                    && !inputs
                        .get(instance)
                        .is_some_and(|seat: &Inputs| seat.walks_member_set(name))
                {
                    return Err(format!(
                        "native hook member group `{name}` of plane `{instance}` has no configured plane walk"
                    ));
                }
            }
        }
        let exposed = cfg
            .hooks
            .iter()
            .filter(|(_, hook)| hook.expose_message)
            .map(|(name, _)| name.clone())
            .collect();
        // Decided once, at assembly: whether any answer of this generation samples its p95 ring.
        let samples_head_times = cfg.hooks.values().any(|hook| {
            hook.signals
                .contains(&busbar_contract::signal::Signal::CandidateLatencyP95Ms)
        });
        Ok(Self {
            inputs,
            exposed,
            samples_head_times,
        })
    }

    /// Whether a hook of this configuration declares the p95 head time (`candidate_latency_p95_ms`):
    /// only then do the generation's answers write their routes' p95 rings
    /// ([`busbar_kernel_egress::ports::HeadTime`]).
    pub(crate) fn samples_head_times(&self) -> bool {
        self.samples_head_times
    }

    /// The implicit strategy hook instances the captured seats need: a member set (or an `on_error`
    /// chain) naming a strategy word no configured hook carries is served by one instance named after
    /// the word, opened with empty settings from the unique admitted image declaring it
    /// (`plane_native_hooks::implicit_strategies`). Without these rows the seat's bind finds no opened
    /// port for the word and refuses every member set naming a declared strategy word. A
    /// configuration whose words do not resolve yields no row here: the bind refuses it in its own
    /// words.
    pub(crate) fn implicit(
        &self,
        cfg: &RootCfg,
        registry: &MinRegistry,
        instances: &[Configured],
    ) -> Vec<Configured> {
        let configured = cfg
            .hooks
            .iter()
            .map(|(name, hook)| {
                (
                    name.clone(),
                    registry
                        .identity_of(&hook.plugin)
                        .unwrap_or_else(|| hook.plugin.clone()),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let words = registry
            .hook_words()
            .into_iter()
            .map(|(image, words)| (image.to_owned(), words.into_iter().map(Box::from).collect()))
            .collect::<BTreeMap<String, Vec<Box<str>>>>();
        let mut implicit = BTreeMap::new();
        for inputs in self.inputs.values() {
            if let Ok(needed) = inputs.implicit_strategies(&configured, &words) {
                implicit.extend(needed);
            }
        }
        implicit
            .into_iter()
            .filter(|(word, _)| {
                !instances
                    .iter()
                    .any(|one| one.kind == KindCode::Hook && one.name == *word)
            })
            .map(|(word, image)| Configured {
                kind: KindCode::Hook,
                identity: image,
                limits: busbar_kernel::appbuild::instance_limits(cfg, "hooks", &word),
                private_reach: busbar_kernel::appbuild::instance_reach(cfg, "hooks", &word),
                name: word,
                config: b"{}".to_vec().into(),
            })
            .collect()
    }

    fn check_instances(&self, instances: &[Configured]) -> Result<(), String> {
        let mut planes = BTreeSet::new();
        for instance in instances.iter().filter(|one| one.kind == KindCode::Plane) {
            if !planes.insert(instance.name.as_str()) {
                return Err(format!(
                    "native hook plan repeats plane `{}`",
                    instance.name
                ));
            }
        }
        if planes.len() != self.inputs.len()
            || !self
                .inputs
                .keys()
                .all(|name| planes.contains(name.as_str()))
        {
            return Err("native hook plan differs from the candidate plane instances".into());
        }
        Ok(())
    }
}

pub(crate) struct Environment {
    plan: Plan,
    governance: Arc<busbar_kernel::governance::GovState>,
    cost: Arc<busbar_kernel::cost::CostBasis>,
    amendments: Arc<busbar_kernel::audit::amend::NodeAmendments>,
    call_budget: Duration,
}

impl Environment {
    pub(crate) fn new(plan: Plan, app: &busbar_kernel::state::App) -> Result<Self, String> {
        Ok(Self {
            plan,
            governance: app
                .governance
                .clone()
                .ok_or("native hooks need the admitted governance owner")?,
            cost: Arc::clone(&app.cost),
            amendments: Arc::clone(&app.amendments),
            call_budget: crate::root::min3_boot::DEFAULT_CALL_BUDGET,
        })
    }

    /// Core's refusal map for a plane of this generation: the fixed texts, and the MESSAGE of every
    /// hook the operator exposed (`hooks.<name>.expose_message: true`); every other hook's reject is
    /// stated in core's words only.
    pub(super) fn refusals(&self) -> busbar_kernel::refusal::CoreRefusals {
        let mut refusals = busbar_kernel::refusal::CoreRefusals::new();
        for hook in &self.plan.exposed {
            refusals.expose_hook_message(hook.as_str());
        }
        refusals
    }

    pub(super) fn bind(
        &self,
        registry: &MinRegistry,
        instance: &str,
        driver: PortDriver,
        opened: &BTreeMap<String, Opened>,
    ) -> Result<PortDriver, String> {
        let inputs = self.plan.inputs.get(instance).ok_or_else(|| {
            format!("native plane `{instance}` has no captured candidate hook plan")
        })?;
        let ports = opened
            .iter()
            .map(|(name, hook)| {
                let timeout =
                    crate::root::min3_boot::call_timeout(self.call_budget, hook.limits.timeout_ms);
                (
                    name.clone(),
                    OpenedHook {
                        port: Arc::clone(&hook.port),
                        image: Arc::clone(&hook.who.plugin),
                        words: hook
                            .described
                            .paths(busbar_plugin_sdk::kinds::hook::hook::tag::D_WORD)
                            .map(Box::from)
                            .collect(),
                        timeout,
                    },
                )
            })
            .collect();
        let words = registry
            .hook_words()
            .into_iter()
            .map(|(image, words)| (image.to_owned(), words.into_iter().map(Box::from).collect()))
            .collect();
        let routes = driver
            .routes()
            .data
            .iter()
            .chain(driver.routes().upgrade.iter())
            .chain(driver.routes().line.iter())
            .chain(driver.routes().recovery.iter())
            .map(|route| route.route)
            .collect();
        // OUTPUT-GATE: an output gate attaches only where the plane states its output document.
        let plane = driver.port();
        let bindings = inputs.bind(
            SeatPlane {
                routes,
                output: plane.output_content_type(),
            },
            &ports,
            &words,
            Arc::clone(&self.governance),
            Arc::clone(&self.cost),
            Arc::clone(&self.amendments),
        )?;
        Ok(if bindings.has_hooks() {
            driver.with_hooks(Arc::new(bindings))
        } else {
            driver
        })
    }

    pub(super) fn check_groups(&self, instances: &[Configured]) -> Result<(), String> {
        self.plan.check_instances(instances)
    }
}

#[derive(Clone)]
pub(crate) struct Opened {
    pub(crate) who: Namespace,
    pub(crate) port: Arc<dyn busbar_ports::hook::HookPort>,
    pub(crate) described: busbar_plugin_loader::instance::Described,
    pub(crate) limits: busbar_plugin_sdk::host_side::caller::InstanceLimits,
}

pub(super) fn configured(cfg: &RootCfg) -> Result<Vec<Configured>, String> {
    let seal = busbar_kernel::seal::lend();
    let mut hooks = cfg.hooks.iter().collect::<Vec<_>>();
    hooks.sort_by_key(|(name, _)| *name);
    hooks
        .into_iter()
        .map(|(name, hook)| {
            Ok(Configured {
                kind: KindCode::Hook,
                identity: hook.plugin.clone(),
                name: name.clone(),
                config: hook
                    .settings
                    .encode()
                    .map_err(|why| format!("hooks.{name}: {why}"))?
                    .into_exposed(&seal)
                    .into(),
                limits: busbar_kernel::appbuild::instance_limits(cfg, "hooks", name),
                private_reach: busbar_kernel::appbuild::instance_reach(cfg, "hooks", name),
            })
        })
        .collect()
}

pub(super) async fn open(
    built: &Built,
    prepared: PreparedInstance,
    prefix: Arc<BootSecrets>,
    records: Records,
    directory: Directory,
) -> Result<Opened, OpenError> {
    // The reservation keeps the operator's `module` word, which may be a `former_names` word; the
    // descriptor and the frozen word catalog are keyed by the admitted image's canonical identity.
    let identity = built
        .registry
        .identity_of(prepared.identity())
        .ok_or_else(|| OpenError::Unknown("reserved hook lost its admitted image".into()))?;
    let described = built
        .registry
        .described(&identity)
        .ok_or_else(|| OpenError::Unknown("reserved hook lost its admitted descriptor".into()))?;
    let who = Namespace {
        plugin: Arc::from(identity),
        name: Arc::from(prepared.name()),
        instance: prepared.id(),
        slot: prepared.slot(),
    };
    let refs = prefix.refs();
    let needs = built.needs_for(prefix, records, directory);
    let (port, limits) = built
        .registry
        .open_hook_reserved_with_limits(prepared, &needs, &refs)
        .await?;
    Ok(Opened {
        who,
        port,
        described,
        limits,
    })
}
