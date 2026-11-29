// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::port`'s off-path code: a plane instance's driver, bound once per serving
//! generation to its opened port. Its route table, the route index a request looks its mounted
//! route up in, and its declared usage classes are built here; a request only reads them.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use busbar_contract::services::Caller;
use busbar_ports::plane::PlanePort;
use tracing::callsite::Identifier;
use tracing::field::FieldSet;
use tracing::metadata::Kind;
use tracing::Metadata;

use crate::host_services::KernelServices;
use crate::plane_driver::port::{PortDriver, PortSeat};
use crate::plane_driver::port_auth::NoTickets;
use crate::plane_driver::port_routes::{plan, Mounted, PortRoutes, RouteRefused};
use crate::plane_driver::timing::{
    Head, Pick, Site, Spans, CORE_SPANS, ENTRY_TARGET, FORWARD_CORE_FIELDS, FORWARD_LABELS_MAX,
    FORWARD_TARGET,
};
use crate::plane_driver::CoreAudit;
use crate::refusal::RefusalMap;

impl PortDriver {
    /// Binds an already-opened plane to its complete kernel services and caller.
    /// Image admission and instance opening belong to the composition root.
    pub fn new(
        port: Arc<dyn PlanePort>,
        services: Arc<KernelServices>,
        caller: Caller,
        refusals: Arc<dyn RefusalMap>,
        classes: &(dyn Fn(u32) -> Option<u32> + Sync),
    ) -> Result<Self, RouteRefused> {
        let routes = plan(&*port, classes)?;
        let usage: Arc<[String]> = port
            .usage_classes()
            .iter()
            .map(|u| u.class.to_string())
            .collect();
        let fee_units: Arc<[u32]> = usage
            .iter()
            .enumerate()
            .filter(|(_, class)| {
                matches!(
                    class.as_str(),
                    busbar_contract::plane::PER_REQUEST | busbar_contract::plane::PER_SESSION
                )
            })
            .filter_map(|(at, _)| u32::try_from(at).ok())
            .collect();
        // The same fee units as a set, read off that scan: decided once, here.
        let declared_fee_units = crate::auth::route_record::FeeUnits::of(
            fee_units
                .iter()
                .filter_map(|at| usage.get(usize::try_from(*at).ok()?))
                .map(String::as_str),
        );
        let mounted = route_index(&routes);
        let spans = bind_spans(&*port, &mounted);
        let declared = Arc::from(port.usage_classes());
        let audit: Arc<dyn crate::plane_driver::AuditSink> = Arc::new(CoreAudit);
        let stated = crate::plane_driver::stated_audit::StatedAudits::new(
            Arc::clone(caller.namespace()),
            Arc::clone(&audit),
        )
        .register();
        Ok(Self {
            port,
            services,
            caller,
            refusals,
            audit,
            stated,
            routes,
            mounted,
            tickets: Arc::new(NoTickets),
            ticket_desk: None,
            root_term: None,
            usage,
            fee_units,
            declared_fee_units,
            classes: declared,
            hooks: None,
            spans,
            unmounted: std::sync::RwLock::default(),
        })
    }
}

impl PortSeat {
    /// A plane instance's own lane, `<instance><PLANE_LANE_SEP>`: spelled once as its seat is
    /// built, the shared text every unit the seat bills reads as its member set and first lane
    /// ([`PortSeat::lane`]) rather than each unit spelling its own.
    #[must_use]
    pub fn instance_lane(instance: &str) -> busbar_contract::kept::Text {
        crate::off_path::host_services::instance_lane(instance)
    }
}

/// The spans the driver opens (DESIGN-REFINE section 14), built once as it binds: `forward` with
/// core's two fields and one per FK_LABEL fact the plane declared (the first
/// [`FORWARD_LABELS_MAX`], in describe order; a label named as one of core's fields, or twice, is
/// not one), and one field-less entry callsite per mounted route that states D_ROUTE_SPAN. Core reads no
/// word of either: the entry names are the plane's data.
fn bind_spans(port: &dyn PlanePort, mounted: &BTreeMap<u32, Arc<Mounted>>) -> Spans {
    use busbar_plugin_sdk::plane::FK_LABEL;
    let mut fields: Vec<&str> = crate::plane_driver::timing::forward_fields(
        crate::telemetry::MetricWords::of_fallback().member_set,
    )
    .to_vec();
    for (_, flags, name) in port.fact_keys() {
        if fields.len() == FORWARD_CORE_FIELDS + FORWARD_LABELS_MAX {
            break;
        }
        if flags & FK_LABEL != 0 && !fields.contains(&&**name) {
            fields.push(&**name);
        }
    }
    let forward = site(FORWARD_TARGET, "forward", &fields);
    let mut entries = BTreeMap::new();
    for route in mounted.keys() {
        let Some(name) = port.route_span(*route) else {
            continue;
        };
        if name.is_empty() || CORE_SPANS.contains(&name) {
            continue;
        }
        entries.insert(*route, site(ENTRY_TARGET, name, &[]));
    }
    Spans {
        forward,
        entries,
        heads: bind_heads(port, mounted),
    }
}

/// The head-field rules (D_HEAD_SPAN) each mounted route reads before its own entry span, in
/// describe order: a rule that names its span gets one field-less callsite for it, shared by
/// every route it is read on; a rule read on no mounted route builds none. Core reads no word of
/// a field, prefix or name.
fn bind_heads(
    port: &dyn PlanePort,
    mounted: &BTreeMap<u32, Arc<Mounted>>,
) -> BTreeMap<u32, Box<[Head]>> {
    let mut heads: BTreeMap<u32, Vec<Head>> = BTreeMap::new();
    for rule in port.head_spans() {
        let routes: Vec<(u32, bool)> = rule
            .routes
            .iter()
            .copied()
            .filter(|(route, _)| mounted.contains_key(route))
            .collect();
        if routes.is_empty() {
            continue;
        }
        let named = rule
            .span
            .as_deref()
            .filter(|name| !name.is_empty() && !CORE_SPANS.contains(name))
            .map(|name| site(ENTRY_TARGET, name, &[]));
        let prefix: Box<[u8]> = rule
            .prefix
            .as_deref()
            .map_or_else(Box::default, |prefix| prefix.as_bytes().into());
        for (route, own) in routes {
            heads.entry(route).or_default().push(Head {
                field: rule.field.clone(),
                prefix: prefix.clone(),
                pick: if own { Pick::Own } else { Pick::Span(named) },
            });
        }
    }
    heads
        .into_iter()
        .map(|(route, rules)| (route, rules.into_boxed_slice()))
        .collect()
}

/// The bound span callsites, one per distinct (target, name, fields): a plane bound again in a
/// later serving generation reuses its callsites, so the callsites tracing requires to live for
/// the process stay bounded by the shapes the planes stated.
static SITES: Mutex<Vec<&'static Site>> = Mutex::new(Vec::new());

/// The callsite of a span named `name` with `fields` at the hot-path level, made the first time
/// that shape is bound and registered with tracing.
fn site(target: &'static str, name: &str, fields: &[&str]) -> &'static Site {
    let mut sites = SITES.lock().unwrap_or_else(PoisonError::into_inner);
    let same = |site: &&'static Site| {
        site.meta.get().is_some_and(|meta| {
            meta.target() == target
                && meta.name() == name
                && meta
                    .fields()
                    .iter()
                    .map(|f| f.name())
                    .eq(fields.iter().copied())
        })
    };
    if let Some(site) = sites.iter().copied().find(same) {
        return site;
    }
    let leak = |text: &str| -> &'static str { Box::leak(Box::<str>::from(text)) };
    let names: Vec<&'static str> = fields.iter().map(|field| leak(field)).collect();
    let names: &'static [&'static str] = names.leak();
    let site: &'static Site = Box::leak(Box::new(Site::unset()));
    let meta = Metadata::new(
        leak(name),
        target,
        crate::observability::HOTPATH_LEVEL,
        Some(file!()),
        Some(line!()),
        Some(target),
        FieldSet::new(names, Identifier(site)),
        Kind::SPAN,
    );
    if site.meta.set(meta).is_ok() {
        tracing::callsite::register(site);
    }
    sites.push(site);
    site
}

/// The data, upgrade and admin routes by id, in that order of precedence (the first that states an
/// id keeps it), each shared so a request takes its route without copying it.
fn route_index(routes: &PortRoutes) -> BTreeMap<u32, Arc<Mounted>> {
    let mut index = BTreeMap::new();
    for mounted in routes
        .data
        .iter()
        .chain(&routes.upgrade)
        .chain(&routes.admin)
    {
        index
            .entry(mounted.route)
            .or_insert_with(|| Arc::new(mounted.clone()));
    }
    index
}

/// Declare the credential carriers of one admitted auth instance (its `D_CARRIER` fields), before any route is
/// served under the generation that admits it. A name that is not a header field name declares nothing.
/// Off the request path: the composition root declares them as it admits a generation's auth
/// instances (`busbar::root::min3_auth`, `declare_auth_carriers`).
pub fn declare_carriers<'a>(carriers: impl IntoIterator<Item = &'a str>) {
    let named: Vec<crate::plane_driver::port::Carrier> = carriers
        .into_iter()
        .filter_map(|carrier| http::HeaderName::from_bytes(carrier.as_bytes()).ok())
        .map(|name| crate::plane_driver::port::Carrier(Box::from(name.as_str())))
        .collect();
    grow(&crate::plane_driver::port::DECLARED_CARRIERS, &named);
}

/// Declare the query carriers of one admitted auth instance (its `CF_QUERY` `D_CARRIER` fields): a query
/// parameter no plane is lent, whichever route's chain judged the request. An empty name declares nothing.
/// Off the request path, like [`declare_carriers`].
pub fn declare_query_carriers<'a>(carriers: impl IntoIterator<Item = &'a str>) {
    let named: Vec<Box<str>> = carriers
        .into_iter()
        .filter(|carrier| !carrier.is_empty())
        .map(Box::from)
        .collect();
    grow(&crate::plane_driver::port::DECLARED_QUERY_CARRIERS, &named);
}

/// Add `named` to a process's declared carriers, once each: never withdrawn (closed, never open).
fn grow<K: Clone + Eq + std::hash::Hash>(
    declared: &arc_swap::ArcSwap<foldhash::HashSet<K>>,
    named: &[K],
) {
    let known = declared.load();
    if named.iter().all(|name| known.contains(name)) {
        return;
    }
    drop(known);
    declared.rcu(|known| {
        let mut grown = foldhash::HashSet::clone(known);
        grown.extend(named.iter().cloned());
        grown
    });
}
