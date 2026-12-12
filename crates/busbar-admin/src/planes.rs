// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane kinds of the admin discovery (rc1's `GET /kinds?category=plane` rows, `GET /kinds/{kind}/instances`
//! and `GET /kinds/{kind}/instances/{id}` for a plane kind). Every linked plane image is one kind, named by its
//! instance key (rc1's `plane_kind` of the key: `llm`, `mcp`, `a2a`, `streaming`, `decisions`) and stating the
//! root term its describe declares; a plane the generation in force opened is its one instance, whose describe
//! lists the data and upgrade routes it serves (`runtime.plane.data_routes`).

use std::fmt::Write as _;

use busbar_engine::snapshot::Route;
use busbar_engine::Serving;
use busbar_host::Image;
use busbar_plugin_sdk::plane::{
    tag as pt, KeyDeclRec, CALLER_ANYONE, CALLER_PUBLIC, CALLER_SIGNED, FK_CORE_NAMED,
    FK_CORE_SERVED, ROUTE_UPGRADE,
};
use busbar_plugin_sdk::records::Records;

use crate::{hex, quote, Answer};

/// One linked plane kind: its kind id, root term, image and the record attributes it declares (`D_FACT_KEY` with
/// FK_CORE_SERVED or FK_CORE_NAMED: name and source), in declared order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PlaneKind {
    kind: String,
    term: String,
    plugin: String,
    version: String,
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

/// rc1's `plane_kind`: the key folded to the kind grammar (lower-case alphanumerics and `_`, at most 32, a letter
/// first).
fn kind_of(key: &str) -> String {
    let mut id: String = key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(32)
        .collect();
    if !id.starts_with(|c: char| c.is_ascii_lowercase()) {
        id.insert(0, 'p');
        id.truncate(32);
    }
    id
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

/// A quoted strong entity tag of `text`: the first 32 hex digits of its SHA-256.
fn etag(text: &str) -> String {
    let digest = hex(&busbar_crypto::sha256(text.as_bytes()));
    quote(&format!("\"{}\"", digest.get(..32).unwrap_or_default()))
}

/// The opened serving of `plane` in the generation in force.
fn opened<'s>(plane: &PlaneKind, servings: &'s [Serving]) -> Option<&'s Serving> {
    servings.iter().find(|s| s.snapshot.term == plane.term)
}

/// `GET /kinds[?category=plane]`: one row per linked plane kind. Another category lists no plane.
pub(crate) fn list(planes: &[PlaneKind], servings: &[Serving], query: &str) -> Answer {
    let category = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("category="));
    let mut rows = Vec::new();
    for plane in planes
        .iter()
        .filter(|_| category.is_none_or(|c| c == "plane"))
    {
        let count = usize::from(opened(plane, servings).is_some());
        let mut row = String::with_capacity(512);
        let _ = write!(
            row,
            r#"{{"kind":{kind},"category":"plane","plane":{key},"root_term":{term},"grant_field":{grant},"served":{served},"display":{{"label":{kind},"plural":{kind},"description":{kind}}},"instance_count":{count},"views":[],"record_attributes":"#,
            kind = quote(&plane.kind),
            key = quote(busbar_engine::audit::instance_of(&plane.term)),
            term = quote(&plane.term),
            grant = quote(&format!("allowed_{}", plane.term)),
            served = count > 0,
        );
        record_attributes(&plane.attributes, &mut row);
        row.push_str(r#","descriptors_uniform":true"#);
        let tag = etag(&row);
        let _ = write!(row, r#","etag":{tag}}}"#);
        rows.push(row);
    }
    Answer::new(
        200,
        format!(r#"{{"items":[{}],"next_cursor":null}}"#, rows.join(",")),
    )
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
        .filter(|(bit, _)| route.methods & bit != 0)
        .map(|(_, name)| quote(name))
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
        quote(&route.pattern),
    );
}

/// `GET /kinds/{kind}/instances[/{id}]` for a plane kind: `None` when `kind` is no linked plane's.
pub(crate) fn instances(
    planes: &[PlaneKind],
    servings: &[Serving],
    method: &str,
    route: &str,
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
        let mut row = String::from("{");
        if serving.is_some() {
            instance_row(plane, &mut row);
            let tag = etag(&row);
            let _ = write!(row, r#","etag":{tag}}}"#);
        }
        let items = if serving.is_some() { row.as_str() } else { "" };
        return Some(Answer::new(
            200,
            format!(r#"{{"items":[{items}],"next_cursor":null}}"#),
        ));
    }
    let Some(serving) = serving.filter(|_| rest.strip_prefix('/') == Some(id)) else {
        return Some(Answer::refuse(
            404,
            "unknown_resource",
            format!(
                "instance `{kind}/{}` not found",
                rest.trim_start_matches('/')
            ),
        ));
    };
    let mut body = String::from("{");
    instance_row(plane, &mut body);
    let classes: Vec<String> = plane
        .things
        .iter()
        .map(|class| format!(r#"{{"class":{},"family":"count"}}"#, quote(class)))
        .collect();
    let fees: Vec<String> = ["per_request", "per_session"]
        .into_iter()
        .filter(|unit| plane.things.iter().any(|class| class == unit))
        .map(quote)
        .collect();
    let bag = if serving.snapshot.plane_bag.is_empty() {
        "{}"
    } else {
        serving.snapshot.plane_bag.as_str()
    };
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
