// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane kind and instance discovery for `GET /kinds` and `GET /kinds/{kind}/instances`.

use std::fmt::Write as _;

use busbar_engine::snapshot::Route;
use busbar_engine::Serving;
use busbar_host::Image;
use busbar_plugin_sdk::plane::{
    tag as pt, KeyDeclRec, CALLER_ANYONE, CALLER_PUBLIC, CALLER_SIGNED, FK_CORE_NAMED,
    FK_CORE_SERVED, ROUTE_UPGRADE,
};
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::yaml::ValueExt as _;

use crate::{hex, quote, Answer};

/// Linked plane kind metadata and its declared record attributes (`D_FACT_KEY`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlaneKind {
    pub(crate) kind: String,
    pub(crate) term: String,
    pub(crate) plugin: String,
    pub(crate) version: String,
    attributes: Vec<(String, &'static str)>,
    things: Vec<String>,
    protocols: Vec<String>,
}

/// The HTTP methods of a route's `METHOD_*` mask, the bit of each its place here.
const METHODS: &str = "GET HEAD POST PUT PATCH DELETE OPTIONS CONNECT TRACE";

/// What one instance's `Describe` states beyond the members every kind shares: each field is JSON.
pub(crate) struct Described<'a> {
    pub(crate) kind: &'a str,
    pub(crate) id: &'a str,
    /// Its plugin's name and version; `None` for a core instance.
    pub(crate) plugin: Option<(&'a str, &'a str)>,
    pub(crate) config: &'a str,
    pub(crate) state: &'a str,
    pub(crate) state_schema: &'a str,
    pub(crate) runtime: &'a str,
    pub(crate) views: &'a str,
    pub(crate) rev: &'a str,
    pub(crate) locked: bool,
}

busbar_engine::impl_one! {
    /// Renders one instance's `Describe`, every required member stated. No instance publishes a settings schema, so its management is the document's.
    pub(crate) fn describe(d: &Described<'_>, extra: &str) -> Answer { let (id, etag) = (quote(d.id), quote(&format!("\"{}\"", d.rev))); let plugin = d.plugin.map_or_else(|| "null".to_owned(), |(name, version)| format!(r#"{{"name":{},"version":{},"publisher":null,"key_fingerprint":null}}"#, quote(name), crate::opt_quote((!version.is_empty()).then_some(version)))); let reason = if d.locked { "config_locked" } else { "schema_unavailable" }; Answer::new(200, format!(r#"{{"id":{id},"name":{id},"kind":{},"plugin":{plugin},"labels":{{}},"etag":{etag},"config":{},"config_schema":null,"state":{},"state_schema":{},"runtime":{},"health":[],"links":[],"views":{},"actions":[],"management":{{"available":false,"reason":"{reason}","plugin_schema_scope":"lifecycle_settings"}}{extra}}}"#, quote(d.kind), d.config, d.state, d.state_schema, d.runtime, d.views)) }
    fn methods_json(mask: u32) -> String { let held: Vec<&str> = METHODS.split(' ').enumerate().filter(|(bit, _)| mask & (1 << bit) != 0).map(|(_, name)| name).collect(); crate::quoted_join(&held) }
}

/// The core instances, in listing order.
pub(crate) const CORE: [&str; 4] = ["durability", "process", "routing", "trust"];

fn kind_of(key: &str) -> String {
    busbar_engine::audit::plane_kind(key)
}

pub(crate) fn kinds_of(images: &[Image]) -> Vec<PlaneKind> {
    let mut out = Vec::new();
    for image in images.iter().filter(|image| image.is_plane()) {
        let declared = image.declared();
        let Some(term) = declared.term else {
            continue;
        };
        let items = image.describe().unwrap_or_default();
        let mut attributes = Vec::new();
        for rec in Records::new(&items)
            .flatten()
            .filter(|rec| rec.tag == pt::D_FACT_KEY)
        {
            let Ok((decl, name)) = rec.pod_tail::<KeyDeclRec>() else {
                continue;
            };
            let source = if decl.flags & FK_CORE_SERVED != 0 {
                "served"
            } else if decl.flags & FK_CORE_NAMED != 0 {
                "named"
            } else {
                continue;
            };
            attributes.push((String::from_utf8_lossy(name).into_owned(), source));
        }
        out.push(PlaneKind {
            kind: kind_of(busbar_engine::audit::instance_of(&term)),
            term,
            plugin: image.name.clone(),
            version: image.version.clone(),
            attributes,
            things: declared.things,
            protocols: declared.protocols,
        });
    }
    out
}

fn record_attributes(attributes: &[(String, &'static str)], out: &mut String) {
    out.push_str(r#"{"type":"object","properties":{"#);
    for (n, (name, source)) in attributes.iter().enumerate() {
        let _ = write!(
            out,
            r#"{}{}:{{"type":"string","source":"{source}"}}"#,
            if n == 0 { "" } else { "," },
            quote(name),
        );
    }
    out.push_str(r#"},"additionalProperties":false}"#);
}

busbar_engine::impl_one! {
    fn etag(text: &str) -> String { quote(&format!("\"{}\"", hex(&busbar_crypto::sha256(text.as_bytes())).get(..32).unwrap_or_default())) }
    pub(crate) fn instance_rev(plane: &PlaneKind, des: &busbar_plugin_sdk::yaml::Value) -> String { let id = busbar_engine::audit::instance_of(&plane.term); let cfg = des.get(&plane.term).map(crate::control::to_json).unwrap_or_default(); hex(&busbar_crypto::sha256(format!("{}\n{id}\n{}\n{}\n{cfg}", plane.kind, plane.plugin, plane.version).as_bytes())).get(..32).unwrap_or_default().to_owned() }
}

fn opened<'s>(plane: &PlaneKind, servings: &'s [Serving]) -> Option<&'s Serving> {
    servings.iter().find(|s| s.snapshot.term == plane.term)
}

busbar_engine::impl_one! {
    /// `GET /kinds[?category=...]`: one row per registered kind across all documented categories, keyset-paginated and bound to `category`.
    pub(crate) fn list(planes: &[PlaneKind], servings: &[Serving], instances: &[crate::Instance], counts: (usize, usize, usize, usize), query: &str) -> Answer { let category = crate::query_param(query, "category"); if let Some(c) = category { if !matches!(c, "plane" | "auth" | "store" | "secret" | "export" | "hook" | "transport" | "core") { return Answer::bad("invalid_query_value", format!("unknown category `{c}`")); } } let ftag = category.map_or_else(|| "none".to_owned(), |c| format!("some:{c}")); let fhash = hex(&busbar_crypto::sha256(ftag.as_bytes())[..8]); let prefix = format!("k1.kinds.{fhash}.."); let (limit, cursor) = match crate::parse_page_query(query, &prefix, 200, &["category"]) { Ok(v) => v, Err(e) => return e }; let mut rows: Vec<(String, String)> = Vec::new(); if category.is_none_or(|c| c == "plane") { for plane in planes { let count = usize::from(opened(plane, servings).is_some()); let mut row = String::with_capacity(512); let _ = write!(row, r#"{{"kind":{kind},"category":"plane","plane":{key},"root_term":{term},"grant_field":{grant},"served":{served},"display":{{"label":{kind},"plural":{kind},"description":{kind}}},"instance_count":{count},"views":[],"record_attributes":"#, kind = quote(&plane.kind), key = quote(busbar_engine::audit::instance_of(&plane.term)), term = quote(&plane.term), grant = quote(&format!("allowed_{}", plane.term)), served = count > 0); record_attributes(&plane.attributes, &mut row); row.push_str(r#","descriptors_uniform":true"#); let tag = etag(&row); let _ = write!(row, r#","etag":{tag}}}"#); rows.push((plane.kind.clone(), row)); } } let (auth_n, hook_n, export_n, secret_n) = counts; let store_n = instances.iter().filter(|i| i.kind == "store").count(); let tr_n = instances.iter().filter(|i| i.kind == "transport").count(); for (cat, cnt) in [("core", CORE.len()), ("auth", auth_n), ("hook", hook_n), ("store", store_n), ("transport", tr_n), ("export", export_n), ("secret", secret_n)] { if cnt > 0 && category.is_none_or(|c| c == cat) { let mut row = format!(r#"{{"kind":{k},"category":{k},"display":{{"label":{k},"plural":{k},"description":{k}}},"instance_count":{cnt},"views":[],"record_attributes":{{"type":"object","properties":{{}},"additionalProperties":false}},"descriptors_uniform":true"#, k = quote(cat)); let tag = etag(&row); let _ = write!(row, r#","etag":{tag}}}"#); rows.push((cat.to_owned(), row)); } } crate::cold_sort_by(&mut rows, |a, b| a.0.cmp(&b.0)); let matched: Vec<(String, String)> = rows.into_iter().filter(|(k, _)| cursor.as_deref().is_none_or(|a| k.as_str() > a)).take(limit.saturating_add(1)).collect(); crate::finish_keyset_page(matched, limit, &prefix, |(k, _)| k.clone(), |(_, r)| r.clone()) }
}

fn instance_row(plane: &PlaneKind, since: u64, out: &mut String) {
    let id = quote(busbar_engine::audit::instance_of(&plane.term));
    let _ = write!(
        out,
        r#""id":{id},"name":{id},"plugin":{{"name":{},"version":{},"publisher":null,"key_fingerprint":null}},"state":{{"status":"ok","since":{since},"reason":null}},"labels":{{}}"#,
        quote(&plane.plugin),
        quote(&plane.version),
    );
}

fn route_row(route: &Route, out: &mut String) {
    let surface = if route.flags & ROUTE_UPGRADE != 0 {
        "upgrade"
    } else {
        "data"
    };
    let auth = match route.caller {
        CALLER_ANYONE => "optional",
        CALLER_SIGNED => "signed_ingress",
        CALLER_PUBLIC => "public",
        _ => "principal",
    };
    let _ = write!(
        out,
        r#"{{"route":{},"surface":"{surface}","methods":[{}],"path":{},"auth":["{auth}"]}}"#,
        route.id,
        methods_json(route.methods),
        quote(&route.pattern)
    );
}

/// Handles `GET /kinds/{kind}/instances[/{id}]` for a plane kind, or `None` if `kind` is not a plane.
pub(crate) fn instances(
    planes: &[PlaneKind],
    servings: &[Serving],
    (desired_doc, locked, since): (&busbar_plugin_sdk::yaml::Value, bool, u64),
    method: &str,
    route: &str,
    query: &str,
) -> Option<Answer> {
    if !matches!(method, "GET" | "HEAD") {
        return None;
    }
    let rest = route.strip_prefix("/kinds/")?;
    let (kind, rest) = rest.split_once("/instances")?;
    let plane = planes.iter().find(|plane| plane.kind == kind)?;
    let serving = opened(plane, servings);
    let id = busbar_engine::audit::instance_of(&plane.term);
    if rest.is_empty() {
        let prefix = format!("k1.instances.{kind}..");
        let (limit, cursor) = match crate::parse_page_query(query, &prefix, 200, &[]) {
            Ok(v) => v,
            Err(e) => return Some(e),
        };
        let page: Vec<&str> = serving
            .is_some()
            .then_some(id)
            .filter(|i| cursor.as_deref().is_none_or(|a| *i > a))
            .into_iter()
            .take(limit.saturating_add(1))
            .collect();
        return Some(crate::finish_keyset_page(
            page,
            limit,
            &prefix,
            |i| (*i).to_owned(),
            |_| {
                let mut row = String::from("{");
                instance_row(plane, since, &mut row);
                let tag = quote(&format!("\"{}\"", instance_rev(plane, desired_doc)));
                let _ = write!(row, r#","etag":{tag}}}"#);
                row
            },
        ));
    }
    let Some(serving) = serving.filter(|_| rest.strip_prefix('/') == Some(id)) else {
        return Some(Answer::unknown(format!(
            "instance `{kind}/{}` not found",
            rest.trim_start_matches('/')
        )));
    };
    let bag = if serving.snapshot.plane_bag.is_empty() {
        "{}"
    } else {
        &serving.snapshot.plane_bag
    };
    let mut runtime = String::new();
    let classes: Vec<String> = plane
        .things
        .iter()
        .map(|c| format!(r#"{{"class":{},"family":"count"}}"#, quote(c)))
        .collect();
    let fees: Vec<String> = ["per_request", "per_session"]
        .into_iter()
        .filter(|u| plane.things.iter().any(|c| c == u))
        .map(quote)
        .collect();
    let admin: Vec<String> = serving
        .snapshot
        .admin
        .iter()
        .map(|r| {
            let (path, methods) = (quote(&r.pattern), methods_json(r.methods));
            format!(
                r#"{{"route":{},"path":{path},"methods":[{methods}]}}"#,
                r.id
            )
        })
        .collect();
    let _ = write!(
        runtime,
        r#"{{"settings":null,"watchdog":null,"crossings":null,"dispatch":null,"open":null,"records":null,"scrub":null,"plane":{{"facts":{{"plane":{},"config_section":{term},"root_term":{term},"billable_classes":[{}],"fee_units":[{}]}},"routes":[{}],"data_routes":["#,
        quote(id),
        classes.join(","),
        fees.join(","),
        admin.join(","),
        term = quote(&plane.term),
    );
    for (n, route) in serving.snapshot.routes.iter().enumerate() {
        if n > 0 {
            runtime.push(',');
        }
        route_row(route, &mut runtime);
    }
    runtime.push_str(r#"],"last_refresh":null}}"#);
    let config = format!("{{{}:{bag}}}", quote(&plane.term));
    let described = Described {
        kind: &plane.kind,
        id,
        plugin: Some((plane.plugin.as_str(), plane.version.as_str())),
        config: &config,
        state: "null",
        state_schema: "null",
        runtime: &runtime,
        views: "[]",
        rev: &instance_rev(plane, desired_doc),
        locked,
    };
    let words = crate::quoted_join(&plane.protocols);
    Some(describe(
        &described,
        &format!(r#","provider_protocols":[{words}]"#),
    ))
}
