// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::registry`'s off-path code: the process plane list's fold (once, at first read, or
//! once per registration set a test binary publishes), the plane dispatch table's build (once per
//! generation), and the config- and schema-time hook types and the door's stated admin schemas
//! (once per configuration or OpenAPI document build).

use crate::plane_driver::registry::{
    BillableClass, DescribedPlane, PlaneDecl, PlaneDeclaration, PlaneHooks, PER_REQUEST,
    PER_SESSION,
};

/// THE CONFIG-TIME VALIDATE HOOK's shape ([`PlaneDecl::config_validate`]): one raw named-definition
/// document, judged on an admin write.
pub(crate) type ConfigValidateHook =
    fn(&PlaneDecl, name: &str, def: &serde_json::Value) -> Result<(), String>;

/// THE ADMIN OpenAPI PATH FRAGMENT HOOK's shape ([`PlaneDecl::openapi`]), read per OpenAPI document
/// build.
pub(crate) type OpenapiHook = fn(&PlaneDecl) -> serde_json::Value;

#[cfg(feature = "openapi-schema")]
pub(crate) type OpenapiSchemasHook = fn(
    &PlaneDecl,
    &mut schemars::SchemaGenerator,
    &mut schemars::SchemaGenerator,
    &mut serde_json::Map<String, serde_json::Value>,
);

#[cfg(not(feature = "openapi-schema"))]
pub(crate) type OpenapiSchemasHook = fn(&PlaneDecl, std::convert::Infallible);

#[cfg(feature = "openapi-schema")]
pub(crate) fn stated_schemas(
    decl: &PlaneDecl,
    schema_gen: &mut schemars::SchemaGenerator,
    _req_gen: &mut schemars::SchemaGenerator,
    _paths: &mut serde_json::Map<String, serde_json::Value>,
) {
    let schemas = crate::plane_driver::door::admin_openapi(decl)
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
        .and_then(|mut blob| {
            blob.get_mut(crate::plane_driver::door::OPENAPI_COMPONENTS)
                .map(serde_json::Value::take)
        })
        .and_then(|mut components| components.get_mut("schemas").map(serde_json::Value::take))
        .and_then(|schemas| match schemas {
            serde_json::Value::Object(schemas) => Some(schemas),
            _ => None,
        });
    if let Some(schemas) = schemas {
        schema_gen.definitions_mut().extend(schemas);
    }
}

/// The fold of the installed declarations, then `registered` (a test binary's own, empty at
/// boot), then the built-ins: read in that order off the three lists, never joined first.
pub(crate) fn merged_boot_plane_decls(
    installed: &[&'static PlaneDecl],
    registered: &[&'static PlaneDecl],
    builtins: &[&'static PlaneDecl],
) -> Vec<&'static PlaneDecl> {
    let mut decls: Vec<&'static PlaneDecl> = Vec::new();
    for d in installed.iter().chain(registered).chain(builtins) {
        if decls.iter().any(|p| p.key == d.key) {
            tracing::info!(
                plane = d.key,
                "skipping a later registration of an already-declared plane (composition-root copy \
                 and built-in copy of one plane)"
            );
            continue;
        }
        decls.push(d);
    }

    // Every key is distinct (deduplicated above) and has a distinct canonical position, so a
    // stable sort orders them exactly as one without ties would.
    let canonical = canonical_key_order(installed, registered, builtins);
    decls.sort_by_key(|d| {
        canonical
            .iter()
            .position(|k| *k == d.key)
            .unwrap_or(canonical.len())
    });

    // Every class a plane bills is a unit name (the ONE grammar,
    // `off_path::governance::units::is_unit_name`), whatever registered the plane: a limit or
    // budget key resolves to a declared class by its text (`governance::units::unit_name`), and a
    // name outside the grammar could share the fleet cap ledger's reserved `#` entries.
    for d in &decls {
        if let Some(class) = (d.billable_classes.iter())
            .find(|class| !crate::off_path::governance::units::is_unit_name(class.class))
        {
            panic!(
                "plane class grammar guard: plane `{}` declares the billable class `{}`, outside \
                 the unit grammar `[a-z0-9_.:]{{1,64}}`",
                d.key, class.class
            );
        }
    }

    let declared: Vec<&PlaneDeclaration> = decls.iter().map(|d| &d.declaration).collect();
    if let Err(refusal) = crate::plane_driver::registry::check_owned_config_claims(
        &declared,
        &crate::plane_driver::registry::core_owned_sections(),
    ) {
        panic!("plane-owned-config dup-claim guard: {refusal}");
    }
    decls
}

pub(crate) fn canonical_key_order(
    installed: &[&'static PlaneDecl],
    registered: &[&'static PlaneDecl],
    builtins: &[&'static PlaneDecl],
) -> Vec<&'static str> {
    let mut order: Vec<&'static str> = Vec::new();
    for d in builtins.iter().chain(installed).chain(registered) {
        if !order.contains(&d.key) {
            order.push(d.key);
        }
    }
    order
}

pub fn build_dispatch(
    decls: &[&'static PlaneDecl],
    slots: &std::collections::BTreeMap<&'static str, &dyn std::any::Any>,
    key_chain: bool,
) -> Result<crate::plane_driver::dispatch::PlaneDispatch, String> {
    let mut dispatch = crate::plane_driver::dispatch::PlaneDispatch::default();
    for decl in decls {
        let Some(slot) = slots.get(decl.key).copied() else {
            continue;
        };
        let claims = (decl.claims)(slot);
        let admission = (decl.admission)(slot);

        let key_admitted = key_chain && crate::plane_driver::door::is_door(decl);
        if !claims.is_empty() && admission.is_none() && !key_admitted {
            return Err(format!(
                "plane `{}` mounts {} path(s) but bound no admission; a mounted plane must bind an \
                 RFC 8707 audience (see PlaneDispatch::admission_for) or claim no path — serving a \
                 claimed path with no audience admits a token minted for any other resource",
                decl.key,
                claims.len()
            ));
        }
        for (path, wire) in claims {
            dispatch = dispatch.mount_key(decl.key, &path, wire);
        }
        if let Some(admission) = admission {
            dispatch = dispatch.admit_key(decl.key, admission);
        }
    }
    Ok(dispatch)
}

/// The published key of every plane in `decls` that declares a signing domain, by plane key:
/// `publish(domain, kid_prefix)` is the deployment's public half for that domain (`None` = no
/// signing key is configured, and no plane gets a row). A plane that declares none gets no row.
/// Off the request path: built once at boot (`crate::boot`) into the boot context.
pub fn published_keys_for(
    decls: &[&'static PlaneDecl],
    publish: impl Fn(&str, &str) -> Option<crate::plane_driver::registry::PublishedKey>,
) -> std::collections::BTreeMap<&'static str, crate::plane_driver::registry::PublishedKey> {
    decls
        .iter()
        .filter_map(|d| {
            let domain = d.signing_domain?;
            let prefix = d.signing_kid_prefix?;
            Some((d.key, publish(domain, prefix)?))
        })
        .collect()
}

fn leaked(text: &str) -> &'static str {
    Box::leak(Box::from(text))
}

fn leaked_list(items: &[&str]) -> &'static [&'static str] {
    items
        .iter()
        .map(|item| leaked(item))
        .collect::<Vec<_>>()
        .leak()
}

/// The words an operator reads for a described plane's member sets and members: each `noun.*`
/// slot it states (`D_METRIC_LABEL`), else its member-set or member label word (its plural that
/// word and `s`), else core's own words.
fn stated_words(
    labels: &'static [(&'static str, &'static str)],
) -> busbar_contract::member_set::MemberSetWords {
    use busbar_contract::member_set::MemberSetWords;
    use busbar_contract::plane::metric_labels::{
        MEMBER_LABEL, MEMBER_SET_LABEL, NOUN_MEMBER, NOUN_MEMBERS, NOUN_MEMBER_SET,
        NOUN_MEMBER_SETS,
    };
    let stated = |slot: &str| -> Option<&'static str> {
        labels
            .iter()
            .find(|(named, _)| *named == slot)
            .map(|&(_, word)| word)
    };
    let plural = |noun: &str, one: &'static str, core_one: &str, core_many: &'static str| {
        stated(noun).unwrap_or_else(|| {
            if one == core_one {
                core_many
            } else {
                leaked(&format!("{one}s"))
            }
        })
    };
    let core = MemberSetWords::CORE;
    let set = stated(NOUN_MEMBER_SET)
        .or_else(|| stated(MEMBER_SET_LABEL))
        .unwrap_or(core.set);
    let member = stated(NOUN_MEMBER)
        .or_else(|| stated(MEMBER_LABEL))
        .unwrap_or(core.member);
    MemberSetWords {
        set,
        sets: plural(NOUN_MEMBER_SETS, set, core.set, core.sets),
        member,
        members: plural(NOUN_MEMBERS, member, core.member, core.members),
    }
}

/// [`DescribedPlane`]'s registry row, made once per admitted plane image at start. The row's hooks
/// are inert: a described plane is served through its port seat, never through a registry hook.
/// The noun one registration is called by (in a not-found answer, an audit action and resource)
/// is the plane's first declared scope kind, else its section. Every declared usage class is a
/// billable class of the row (its `rate_card` units are judged against them like any plane's), and
/// of them the fee units core counts (`per_request`, `per_session`) are its fee units. Off the
/// request path: the start stage (`busbar::root::boot::images`) calls it once per admitted image.
#[must_use]
pub fn described_plane(plane: &DescribedPlane<'_>) -> &'static PlaneDecl {
    let noun = leaked(plane.kinds.first().copied().unwrap_or(plane.section));
    let fee_units: &'static [&'static str] = [PER_REQUEST, PER_SESSION]
        .into_iter()
        .filter(|unit| plane.classes.iter().any(|(class, _)| class == unit))
        .collect::<Vec<_>>()
        .leak();
    let billable_classes: &'static [BillableClass] = plane
        .classes
        .iter()
        .map(|(class, family)| BillableClass {
            class: leaked(class),
            family: leaked(family),
        })
        .collect::<Vec<_>>()
        .leak();
    let scope_kinds: &'static [&'static str] = plane
        .kinds
        .iter()
        .map(|kind| leaked(kind))
        .collect::<Vec<_>>()
        .leak();
    let required_config_sections: &'static [&'static str] = plane
        .required_sections
        .iter()
        .map(|section| leaked(section))
        .collect::<Vec<_>>()
        .leak();
    let record_attributes: &'static [busbar_contract::plane::RecordAttribute] = plane
        .record_attributes
        .iter()
        .map(|&(name, source)| busbar_contract::plane::RecordAttribute {
            name: leaked(name),
            source,
        })
        .collect::<Vec<_>>()
        .leak();
    // The metric words it states on core's series (D287): the row's, so core spells none.
    let metric_labels: &'static [(&'static str, &'static str)] = plane
        .metric_labels
        .iter()
        .map(|&(slot, word)| (leaked(slot), leaked(word)))
        .collect::<Vec<_>>()
        .leak();
    // Where its members and member sets sit, what a request may need of a member, and the words an
    // operator reads for them: its own statements, whatever else it states.
    let member_paths = leaked_list(plane.member_paths);
    let member_set_paths = leaked_list(plane.set_paths);
    let want_keys = leaked_list(plane.want_keys);
    // The classes it declared price-optional (INTERFACE-MOVE row 10), read once at config apply.
    let price_optional = leaked_list(plane.price_optional);
    let words = stated_words(metric_labels);
    let declaration = PlaneDeclaration {
        key: leaked(plane.instance),
        fallback: plane.legacy,
        config_section: leaked(plane.section),
        scope_kinds,
        subject_noun: noun,
        admin_noun: noun,
        audit_kind: noun,
        signing_domain: None,
        signing_kid_prefix: None,
        owned_config_sections: &[],
        price_optional,
        billable_classes,
        class_parents: &[],
        fee_units,
        metric_families: &[],
        record_kinds: &[],
        required_config_sections,
        trust_keys: &[],
        caller_credential_refusal: None,
        metric_labels,
        served_op_classes: &[],
        record_attributes,
        member_paths,
        member_set_paths,
        words,
        want_keys,
    };
    let hooks = PlaneHooks {
        wire_format_names: |_| &[],
        provider_protocols: |_| &[],
        claims: |_| Vec::new(),
        admission: |_| None,
        build: |_, _| None,
        routes: None,
        openapi: None,
        hydrate: None,
        start: None,
        config_validate: None,
        named_def_list: None,
        named_def_get: None,
        registry_contains: None,
        openapi_schemas: None,
        on_swap: None,
        parse_section: None,
        parse_endpoint: None,
        lower_endpoint: None,
        build_runtime: None,
        viewer: None,
        retain_verify_gates: None,
        default_section: None,
    };
    Box::leak(Box::new(PlaneDecl::assemble(declaration, hooks)))
}
