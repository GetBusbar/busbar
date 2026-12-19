// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane kinds of the admin discovery (rc1's `GET /kinds?category=plane` rows, `GET /kinds/{kind}/instances`
//! and `GET /kinds/{kind}/instances/{id}` for a plane kind). Every admitted plane image is one kind, named by its
//! instance key and stating the root term its describe declares; a plane the generation in force opened is its one
//! instance, whose describe lists the data and upgrade routes it serves (`runtime.plane.data_routes`).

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

/// One linked plane kind: its kind id, root term, image and the record attributes it declares (`D_FACT_KEY` with
/// FK_CORE_SERVED or FK_CORE_NAMED: name and source), in declared order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlaneKind {
    pub(crate) kind: String,
    pub(crate) term: String,
    pub(crate) plugin: String,
    pub(crate) version: String,
    attributes: Vec<(String, &'static str)>,
    things: Vec<String>,
}

/// The data-route verbs a route row names (rc1's mount verbs), each with its METHOD_* bit.
const METHODS: [(u32, &str); 5] = [
    (1, "GET"),
    (1 << 2, "POST"),
    (1 << 3, "PUT"),
    (1 << 4, "PATCH"),
    (1 << 5, "DELETE"),
];

/// Shared canonical plane kind identifier (busbar-engine::audit::plane_kind).
fn kind_of(key: &str) -> String {
    busbar_engine::audit::plane_kind(key)
}

/// The plane kinds of the linked `images`, in table order.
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
        });
    }
    out
}

/// The JSON Schema of a kind's record attributes (rc1's `record_attributes`).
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

// A quoted strong entity tag of `text`: the first 32 hex digits of its SHA-256.
busbar_engine::impl_one! {
    fn etag(text: &str) -> String { quote(&format!("\"{}\"", hex(&busbar_crypto::sha256(text.as_bytes())).get(..32).unwrap_or_default())) }
    pub(crate) fn instance_rev(plane: &PlaneKind, des: &busbar_plugin_sdk::yaml::Value) -> String { let id = busbar_engine::audit::instance_of(&plane.term); let cfg = des.get(&plane.term).map(crate::control::to_json).unwrap_or_default(); hex(&busbar_crypto::sha256(format!("{}\n{id}\n{}\n{}\n{cfg}", plane.kind, plane.plugin, plane.version).as_bytes())).get(..32).unwrap_or_default().to_owned() }
}

/// The opened serving of `plane` in the generation in force.
fn opened<'s>(plane: &PlaneKind, servings: &'s [Serving]) -> Option<&'s Serving> {
    servings.iter().find(|s| s.snapshot.term == plane.term)
}

busbar_engine::impl_one! {
    /// `GET /kinds[?category=...]`: one row per registered kind across all documented categories, keyset-paginated and bound to `category`.
    pub(crate) fn list(planes: &[PlaneKind], servings: &[Serving], instances: &[crate::Instance], counts: (usize, usize, usize, usize), query: &str) -> Answer { let category = crate::query_param(query, "category"); if let Some(c) = category { if !matches!(c, "plane" | "auth" | "store" | "secret" | "export" | "hook" | "transport" | "core") { return Answer::bad("invalid_query_value", format!("unknown category `{c}`")); } } let ftag = category.map_or_else(|| "none".to_owned(), |c| format!("some:{c}")); let fhash = hex(&busbar_crypto::sha256(ftag.as_bytes())[..8]); let prefix = format!("k1.kinds.{fhash}.."); let (limit, cursor) = match crate::parse_page_query(query, &prefix, 200, &["category"]) { Ok(v) => v, Err(e) => return e }; let mut rows: Vec<(String, String)> = Vec::new(); if category.is_none_or(|c| c == "plane") { for plane in planes { let count = usize::from(opened(plane, servings).is_some()); let mut row = String::with_capacity(512); let _ = write!(row, r#"{{"kind":{kind},"category":"plane","plane":{key},"root_term":{term},"grant_field":{grant},"served":{served},"display":{{"label":{kind},"plural":{kind},"description":{kind}}},"instance_count":{count},"views":[],"record_attributes":"#, kind = quote(&plane.kind), key = quote(busbar_engine::audit::instance_of(&plane.term)), term = quote(&plane.term), grant = quote(&format!("allowed_{}", plane.term)), served = count > 0); record_attributes(&plane.attributes, &mut row); row.push_str(r#","descriptors_uniform":true"#); let tag = etag(&row); let _ = write!(row, r#","etag":{tag}}}"#); rows.push((plane.kind.clone(), row)); } } let (auth_n, hook_n, export_n, secret_n) = counts; let store_n = instances.iter().filter(|i| i.kind == "store").count(); let tr_n = instances.iter().filter(|i| i.kind == "transport").count(); for (cat, cnt) in [("core", 2usize), ("auth", auth_n), ("hook", hook_n), ("store", store_n), ("transport", tr_n), ("export", export_n), ("secret", secret_n)] { if cnt > 0 && category.is_none_or(|c| c == cat) { let mut row = format!(r#"{{"kind":{k},"category":{k},"served":true,"display":{{"label":{k},"plural":{k},"description":{k}}},"instance_count":{cnt},"views":[],"descriptors_uniform":true"#, k = quote(cat)); let tag = etag(&row); let _ = write!(row, r#","etag":{tag}}}"#); rows.push((cat.to_owned(), row)); } } rows.sort_by(|a, b| a.0.cmp(&b.0)); let matched: Vec<(String, String)> = rows.into_iter().filter(|(k, _)| cursor.as_deref().is_none_or(|a| k.as_str() > a)).take(limit.saturating_add(1)).collect(); crate::finish_keyset_page(matched, limit, &prefix, |(k, _)| k.clone(), |(_, r)| r.clone()) }
}

/// The instance row of `plane` (its id is its instance key).
fn instance_row(plane: &PlaneKind, out: &mut String) {
    let id = quote(busbar_engine::audit::instance_of(&plane.term));
    let _ = write!(
        out,
        r#""id":{id},"name":{id},"plugin":{{"name":{},"version":{},"publisher":null,"key_fingerprint":null}},"state":{{"status":"ok","since":null,"reason":null}},"labels":{{}}"#,
        quote(&plane.plugin),
        quote(&plane.version),
    );
}

/// One data or upgrade route row: its id, surface, verbs, pattern and caller class.
fn route_row(route: &Route, out: &mut String) {
    let surface = if route.flags & ROUTE_UPGRADE != 0 {
        "upgrade"
    } else {
        "data"
    };
    let methods: Vec<String> = METHODS
        .iter()
        .filter(|(b, _)| route.methods & b != 0)
        .map(|(_, n)| quote(n))
        .collect();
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
        methods.join(","),
        quote(&route.pattern)
    );
}

/// `GET /kinds/{kind}/instances[/{id}]` for a plane kind: `None` when `kind` is no linked plane's.
pub(crate) fn instances(
    planes: &[PlaneKind],
    servings: &[Serving],
    desired_doc: &busbar_plugin_sdk::yaml::Value,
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
                instance_row(plane, &mut row);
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
    let (mut body, bag) = (
        String::from("{"),
        if serving.snapshot.plane_bag.is_empty() {
            "{}"
        } else {
            &serving.snapshot.plane_bag
        },
    );
    instance_row(plane, &mut body);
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
    let _ = write!(
        body,
        r#","kind":{},"config":{{{term}:{bag}}},"runtime":{{"plane":{{"facts":{{"plane":{},"config_section":{term},"root_term":{term},"billable_classes":[{}],"fee_units":[{}]}},"routes":[],"data_routes":["#,
        quote(&plane.kind),
        quote(id),
        classes.join(","),
        fees.join(","),
        term = quote(&plane.term),
    );
    for (n, route) in serving.snapshot.routes.iter().enumerate() {
        if n > 0 {
            body.push(',');
        }
        route_row(route, &mut body);
    }
    body.push_str(r#"],"last_refresh":null}}}"#);
    Some(Answer::new(200, body))
}
