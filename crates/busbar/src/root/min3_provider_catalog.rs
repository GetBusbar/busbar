// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Materialize the candidate's provider destinations without choosing a request route.
//!
//! Root supplies allocations from the same namespace as its actual registrations. This helper
//! never allocates IDs, infers a registered name from a provider/member string, opens credentials,
//! installs a table, or supplies a default member group. The member table is deliberately separate from
//! CHANNEL's registration table. Root retains both it and the exact target association with the
//! candidate image lease, and publishes only after connector/money/hook preparation succeeds.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use busbar_contract::conn::codes::KEEP_ALL_EXCEPT_DENIED;
use busbar_contract::conn::NeedId;
use busbar_contract::dest::DestinationId;
use busbar_contract::json;
use busbar_contract::transport::trust::Anchors;
use busbar_kernel::auth_bindings::caller_source::UpstreamCredentialSource;
use busbar_kernel::auth_bindings::native::SelectedRouteKey;
use busbar_kernel::auth_bindings::ProviderBindings;
use busbar_kernel::config::{min3::UpstreamCfg, RootCfg};
use busbar_kernel::plane_driver::port_egress::{
    MemberTarget, SeatMember, SeatMemberSet, TargetDefinition, Targets,
};
use busbar_kernel::plane_driver::port_upstream::TargetIdentity;
use busbar_kernel::plane_driver::provider_catalog::{CatalogPlan, ProviderAuthSelection};
use busbar_kernel::plane_driver::{MemberRoute, ResponseKeep};
use busbar_kernel::upstreams::{ConfiguredUpstreams, UpstreamAuth, UpstreamDef};
use busbar_kernel_egress::ports::MemberSlots;
use busbar_plugin_abi::auth::{STYLE_CALLER, STYLE_FRAME, STYLE_PER_REQUEST, STYLE_SCOPE};
use serde::Serialize;
use tokio::sync::Semaphore;

use super::min3_outbound_auth::{AdmittedStyle, Prepared, SelectedRow, Selection};

/// The root allocator's exact association; all three identities are mandatory.
#[derive(Clone)]
pub(crate) struct Allocation {
    pub(crate) destination: DestinationId,
    pub(crate) need: NeedId,
    /// The need the route's upgraded spelling rides (the kernel route's upgrade ride); held even when
    /// the base URL has no such spelling, so it is never another route's.
    pub(crate) upgrade_need: NeedId,
    pub(crate) upstream: Box<str>,
}

/// Key is (actual walk member group, fully qualified logical member), never wire member/request alias.
pub(crate) type Allocations = BTreeMap<(String, String), Allocation>;

/// The same association feeds resource inventory, actual egress and selected probes.
#[derive(Clone)]
pub(crate) struct Association {
    pub(crate) destination: DestinationId,
    pub(crate) attempt_timeout_ms: Option<u64>,
    /// The member's upstream credential source, fixed at assembly (BYOK-MODEL).
    pub(crate) source: UpstreamCredentialSource,
}

struct StagedRow {
    key: SelectedRouteKey,
    allocation: Allocation,
    definition: Arc<UpstreamDef>,
    target: MemberTarget,
    /// The trust the route dials under (the entry's `tls:` and its private reach).
    anchors: Anchors,
    provider: String,
    connection_required: bool,
    attempt_timeout_ms: Option<u64>,
    source: UpstreamCredentialSource,
}

/// Private preparation facts. They cannot be used as a runnable target table before auth seal.
pub(crate) struct StagedCatalog {
    instance: String,
    rows: BTreeMap<(String, String), StagedRow>,
    auth_rows: Vec<SelectedRow>,
    capacity: BTreeMap<DestinationId, Arc<MemberSlots>>,
}

/// Fully associated routes, still unpublished. Root supplies the exact configured member group policies,
/// actual price/admission receipts, connector declarations and image lease before activation.
pub(crate) struct SealedCatalog {
    pub(crate) instance: String,
    pub(crate) associations: BTreeMap<(String, String), Association>,
    pub(crate) targets: Targets,
    pub(crate) routes: BTreeMap<DestinationId, MemberRoute>,
    pub(crate) members: Vec<SeatMember>,
    /// One semaphore per logical member, shared by that member's destinations across its member groups.
    pub(crate) capacity: BTreeMap<DestinationId, Arc<MemberSlots>>,
}

impl StagedCatalog {
    /// Gather every plane's rows and call min3_outbound_auth::prepare once for the generation.
    pub(crate) fn take_auth_rows(&mut self) -> Vec<SelectedRow> {
        std::mem::take(&mut self.auth_rows)
    }

    /// An exact auth association is required even for an explicitly keyless provider. A table
    /// missing this member group/member/destination fails before any connector declaration or publication.
    pub(crate) fn seal(self, auth: &Prepared) -> Result<SealedCatalog, String> {
        let mut routes = BTreeMap::new();
        let mut members = Vec::with_capacity(self.rows.len());
        let mut associations = BTreeMap::new();
        let mut targets: BTreeMap<String, BTreeMap<String, _>> = BTreeMap::new();
        for (pair, row) in self.rows {
            let binding = auth.for_route(&row.key, row.allocation.destination)?;
            let url = row
                .definition
                .url
                .as_ref()
                .ok_or("catalog definition has no destination")?;
            let mut route = MemberRoute {
                connection_required: row.connection_required,
                need: row.allocation.need,
                base_url: url.to_string(),
                auth: Some(binding),
                provider: busbar_contract::kept::Text::from(Arc::<str>::from(row.provider)),
                keep: ResponseKeep {
                    mode: KEEP_ALL_EXCEPT_DENIED,
                    kept: Vec::new(),
                    denied: Vec::new(),
                },
                rides: std::collections::BTreeMap::new(),
                // Canonical configured-provider reach is anchored to this route's exact URL, with the entry's own
                // TLS identity. It does not change metadata, own-listener, redirects or OPEN_WEB policy.
                anchors: row.anchors,
                ride_anchors: std::collections::BTreeMap::new(),
                spelled: std::collections::BTreeMap::new(),
                framed_ride: None,
                accept: row
                    .definition
                    .insecure_transport
                    .as_ref()
                    .map(|own| own.accept),
            };
            // An upgraded request to the member dials its provider's base URL in the upgraded scheme
            // (an upgraded session dials the member's provider), on the need allocated for it.
            route.ride_messages(row.allocation.upgrade_need);
            routes.insert(row.allocation.destination, route);
            members.push(SeatMember {
                destination: row.allocation.destination,
                upstream: row.definition.name.clone(),
                need: row.allocation.need,
                url: url.clone(),
            });
            associations.insert(
                pair.clone(),
                Association {
                    destination: row.allocation.destination,
                    attempt_timeout_ms: row.attempt_timeout_ms,
                    source: row.source.clone(),
                },
            );
            // Retain the definition in the closure too: replacing a generation's registry
            // cannot alter the actual entry from which this target was constructed.
            targets
                .entry(pair.0)
                .or_default()
                .insert(pair.1, (row.definition, row.target));
        }
        let targets: Targets = Arc::new(move |group, member| {
            targets
                .get(group)?
                .get(member)
                .map(|(_, target)| target.clone())
        });
        Ok(SealedCatalog {
            instance: self.instance,
            associations,
            targets,
            routes,
            members,
            capacity: self.capacity,
        })
    }
}

/// Build actual configured member entries once for this candidate. `registered` and its table
/// are the root's already allocated registration domain, not an operator-supplied list of IDs.
/// Provider auth selections were resolved from this same candidate's admitted image descriptions.
/// No selected request authority is created by this operation.
pub(crate) fn prepare(
    config: &RootCfg,
    plan: &CatalogPlan,
    allocations: &Allocations,
    registered: &SeatMemberSet,
    registered_definitions: &ConfiguredUpstreams,
    bindings: &ProviderBindings,
    styles: &BTreeMap<Box<str>, AdmittedStyle>,
) -> Result<StagedCatalog, String> {
    if registered.member_set != plan.instance {
        return Err("catalog registration reservation belongs to another plane".into());
    }
    if allocations
        .keys()
        .any(|key| !plan.targets().contains_key(key))
    {
        return Err("catalog has an unowned allocation".into());
    }
    if registered_definitions
        .names()
        .any(|name| plan.select(name).is_some())
    {
        return Err("registration and catalog have an ambiguous configured selector".into());
    }
    let mut destinations: BTreeSet<_> = registered.routes.keys().copied().collect();
    let mut needs: BTreeSet<_> = registered.needs().collect();
    let mut names: BTreeSet<Box<str>> = registered_definitions.names().map(Box::from).collect();
    let mut rows = BTreeMap::new();
    let mut auth_rows = Vec::new();
    let mut member_capacity = BTreeMap::<String, Arc<MemberSlots>>::new();
    let mut capacity = BTreeMap::new();
    // The document's own shorthand grammar and the process's secret custody, read once for every entry.
    let no_sugars = busbar_contract::secret_ref::Sugars::default();
    let sugars = config
        .grammar()
        .map_or(&no_sugars, |grammar| &grammar.sugars);
    let custody = busbar_kernel::config::secret::SecretResolver::builtins_only();
    for (pair, target) in plan.targets() {
        let allocation = allocations
            .get(pair)
            .ok_or("catalog route has a missing allocation")?;
        if !destinations.insert(allocation.destination) {
            return Err("catalog destination collision with another selected route".into());
        }
        if !needs.insert(allocation.need) || !needs.insert(allocation.upgrade_need) {
            return Err("catalog need collision with another selected route".into());
        }
        if !names.insert(allocation.upstream.clone()) {
            return Err("catalog upstream name collision with another configured route".into());
        }
        let provider = config
            .providers
            .get(&target.provider)
            .ok_or("catalog provider is absent from its candidate")?;
        // A credential in the URL is not carried (P094: 1.5.5's `user:pass@` is not restored). The
        // refusal names the setting and where the credential goes, and repeats none of the URL.
        if busbar_contract::net::with_url_authority(&provider.base_url, |parts| {
            parts.userinfo.is_some()
        }) {
            return Err(format!(
                "`providers.{name}.base_url` carries userinfo; a provider's credential goes in its auth \
                 binding (`providers.{name}.api_key`, a secret reference, with the `auth:` style its \
                 backend takes), never in its URL",
                name = target.provider
            ));
        }
        let key = SelectedRouteKey {
            plane: plan.instance.as_str().into(),
            member_set: pair.0.as_str().into(),
            member: pair.1.as_str().into(),
        };
        let required = !provider.api_key.is_none()
            || !matches!(&target.auth_selection, ProviderAuthSelection::Implicit);
        let attempt = plan
            .attempt_key(&pair.0, &pair.1)
            .ok_or("catalog auth selection has no target")?;
        // BYOK-MODEL: the member's ONE credential source, fixed here. A Caller source (its carrier fixed at
        // assembly) presents the caller's own key through its own keyless instance
        // (`caller_source::bind_caller`): keyed or keyless provider, never the instance holding the provider's key.
        let source = match (&target.caller_carrier, target.credential_mode) {
            (Some(carrier), _) => UpstreamCredentialSource::Caller(carrier.clone()),
            (None, busbar_contract::config::UpstreamCreds::Own) => {
                UpstreamCredentialSource::Operator
            }
            (None, busbar_contract::config::UpstreamCreds::Connection) => {
                UpstreamCredentialSource::Connection
            }
            (None, busbar_contract::config::UpstreamCreds::Passthrough) => {
                return Err("a passthrough member has no caller carrier fixed at assembly".into())
            }
        };
        let (selection, upstream_auth) = if let UpstreamCredentialSource::Caller(_) = &source {
            let name = bindings
                .by_caller
                .get(&attempt)
                .ok_or("caller provider binding is absent")?;
            let style = styles
                .get(name)
                .ok_or("caller provider style is not admitted")?;
            if style.flags & (STYLE_CALLER | STYLE_SCOPE | STYLE_FRAME) != 0
                || style.flags & STYLE_PER_REQUEST == 0
            {
                return Err(
                    "a passthrough member's outbound style must present a per-request credential"
                        .into(),
                );
            }
            (
                Selection::Instance(name.clone()),
                Some(UpstreamAuth {
                    instance: name.clone(),
                    cache_max_s: None,
                    connect_callback: None,
                    caller: false,
                    scoped: false,
                    per_request: true,
                    framed: false,
                }),
            )
        } else if required {
            let name = bindings
                .by_attempt
                .get(&attempt)
                .ok_or("required provider binding is absent")?;
            let style = styles
                .get(name)
                .ok_or("required provider style is not admitted")?;
            (
                Selection::Required(attempt),
                Some(UpstreamAuth {
                    instance: name.clone(),
                    cache_max_s: None,
                    connect_callback: None,
                    caller: style.flags & STYLE_CALLER != 0,
                    scoped: style.flags & STYLE_SCOPE != 0,
                    per_request: style.flags & STYLE_PER_REQUEST != 0,
                    framed: style.flags & STYLE_FRAME != 0,
                }),
            )
        } else {
            if bindings.by_attempt.contains_key(&attempt) {
                return Err("keyless catalog route has an unexpected auth binding".into());
            }
            (Selection::None, None)
        };

        // Reuse the existing typed registration reader for URL/name and TLS validation. This is core's
        // materialization of an existing provider, not a new plane/operator configuration bag: the entry's
        // destination and its TLS identity (`tls:`, core's upstream grammar, ARCH-PLAN D2), one reader for both.
        #[derive(Serialize)]
        struct Connection<'a, Tls> {
            url: &'a str,
            allow_private: bool,
            // The provider's `tls:` block, whichever tree the provider catalog holds it in.
            #[serde(skip_serializing_if = "Option::is_none")]
            tls: Option<&'a Tls>,
        }
        let entry = json::to_value(&Connection {
            url: &provider.base_url,
            allow_private: true,
            tls: provider.tls.as_ref(),
        })
        .map_err(|_| "configured provider destination cannot be represented")?;
        let at = format!("providers.{}", target.provider);
        let mut definition = UpstreamDef::from_config_at(
            &allocation.upstream,
            &at,
            &entry,
            &UpstreamCfg {
                resource: target.resource.clone(),
                ..UpstreamCfg::default()
            },
            // `tls.client_identity` is a secret reference, read under the document's own shorthand grammar.
            sugars,
            &busbar_kernel::plugin_config::upstream_anchor,
        )
        .map_err(|why| {
            format!(
                "configured provider destination or allocated upstream name is invalid: {}",
                why.join("; ")
            )
        })?;
        definition.auth = upstream_auth;
        // The provider entry's own acceptance (`providers.<p>.insecure_transport`, the operator's document only) is
        // this connection's: it judges the dials to this provider and no other provider's.
        definition.insecure_transport = config
            .min3
            .insecure_transport
            .get(&(
                Box::<str>::from(busbar_kernel::config::min3::PROVIDERS_SECTION),
                Box::<str>::from(target.provider.as_str()),
            ))
            .cloned();
        // The trust this route dials under: the entry's own `tls:`, read by the one reader registrations use.
        let anchors = SeatMemberSet::anchors(&at, &plan.instance, &definition, &custody)?;
        let definition = Arc::new(definition);
        let member_target = MemberTarget {
            definition: Some(TargetDefinition::new(Arc::clone(&definition))),
            resource: definition.resource.clone(),
            identity: TargetIdentity::Catalog {
                wire_format: target.protocol.as_str().into(),
                wire_name: target.wire_name.as_str().into(),
            },
            registered_upstream: Some(definition.name.clone()),
            provider: target.projection.as_ref().into(),
            base_path: target.base_path.as_str().into(),
            flags: 0,
            params: target.params.clone(),
        };
        {
            let limit = target.max_concurrent.unwrap_or(Semaphore::MAX_PERMITS);
            if limit == 0 || limit > Semaphore::MAX_PERMITS {
                return Err(
                    "catalog concurrency limit is outside the runtime capacity range".into(),
                );
            }
            let slots = member_capacity
                .entry(target.member.clone())
                .or_insert_with(|| Arc::new(MemberSlots::new(limit)));
            capacity.insert(allocation.destination, Arc::clone(slots));
        }
        auth_rows.push(SelectedRow {
            key: key.clone(),
            destination: allocation.destination,
            upstream: definition.name.clone(),
            selection,
            source: source.clone(),
            cache_max_s: None,
        });
        rows.insert(
            pair.clone(),
            StagedRow {
                key,
                allocation: allocation.clone(),
                definition,
                target: member_target,
                anchors,
                provider: target.provider.clone(),
                connection_required: target.credential_mode
                    == busbar_contract::config::UpstreamCreds::Connection,
                attempt_timeout_ms: target.attempt_timeout_ms,
                source,
            },
        );
    }
    Ok(StagedCatalog {
        instance: plan.instance.clone(),
        rows,
        auth_rows,
        capacity,
    })
}

#[cfg(test)]
#[path = "tests/provider_catalog_routes.rs"]
mod tests;
