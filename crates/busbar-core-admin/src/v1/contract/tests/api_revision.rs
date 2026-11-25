// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `ADMIN_API_REVISION` is one number per release, and the unreleased release's row holds the
//! current shape of the committed admin API document.

use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _, Value};

/// The release this source was last cut from and the admin API revision that release served.
/// 1.5.5 served no `api_revision` (a client reads its absence as revision 0).
const LAST_RELEASE: (&str, u32) = ("1.5.5", 0);

/// Every RELEASED admin API revision and the structure digest of the document it served, oldest
/// first. Frozen: a released row is what a shipped engine reported, never edited or removed. A
/// release appends the unreleased row here when it is cut and moves [`LAST_RELEASE`] with it.
const RELEASED: &[(u32, &str)] = &[];

/// The one UNRELEASED revision (1.6.0): the last release's revision plus one, and the structure
/// digest of the committed `openapi.json` now. The number never moves during development (owner
/// ruling VERSIONS-ARE-155-PLUS-ONE): a change that moves the document's shape edits this digest
/// in the same commit, so an unrecorded shape change is still red.
const UNRELEASED: (u32, &str) = (
    1,
    "deb7ee8bf314b8164072f358b4ba24f0a43d62d3254425d5011587c9a7d5c898",
);

/// The committed document, published by the default distribution, which embeds and installs it
/// (dist/default/Cargo.toml `[package.metadata.busbar.admin-openapi]`).
const COMMITTED_OPENAPI: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../dist/default/openapi.json"
);

/// Members that are prose wherever they are a schema or operation keyword. Inside a
/// named schema or component map the same words are member names, which are shape.
fn prose(key: &str, value: &Value) -> bool {
    match key {
        "description" | "summary" | "title" => value.as_str().is_some(),
        "example" | "examples" => true,
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ShapeContext {
    Root,
    Components,
    Names,
    Keywords,
}

impl ShapeContext {
    fn child(self, key: &str) -> Self {
        match (self, key) {
            (Self::Root, "components") => Self::Components,
            // OpenAPI component maps contain user-chosen names, not keywords. The examples
            // component map remains prose and is omitted before descending into it.
            (
                Self::Components,
                "schemas" | "responses" | "parameters" | "requestBodies" | "headers"
                | "securitySchemes" | "links" | "callbacks" | "pathItems",
            ) => Self::Names,
            (Self::Keywords, "properties" | "patternProperties" | "$defs" | "definitions") => {
                Self::Names
            }
            // A named entry starts a fresh keyword object, even when its name is "properties".
            _ => Self::Keywords,
        }
    }
}

/// The document's structure as one canonical text: object members in sorted order, prose
/// dropped, the `info` block (the release version and the document's own blurb) left out.
fn shape(value: &Value, context: ShapeContext, out: &mut String) {
    if let Some(members) = value.as_object() {
        let mut sorted: Vec<(&str, &Value)> = members
            .iter()
            .filter(|(key, member)| {
                !(context == ShapeContext::Root && *key == "info")
                    && (context == ShapeContext::Names || !prose(key, member))
            })
            .collect();
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        out.push('{');
        for (key, member) in sorted {
            out.push_str(&format!("{key:?}:"));
            shape(member, context.child(key), out);
            out.push(',');
        }
        out.push('}');
    } else if let Some(items) = value.as_array() {
        out.push('[');
        for item in items.iter() {
            shape(item, ShapeContext::Keywords, out);
            out.push(',');
        }
        out.push(']');
    } else {
        out.push_str(&busbar_contract::json::to_string(value).unwrap_or_else(|_| "?".into()));
    }
}

fn committed_shape_digest() -> String {
    let bytes = std::fs::read(COMMITTED_OPENAPI).expect("read the committed openapi.json");
    let tree = busbar_contract::json::parse_value(&bytes).expect("the committed document parses");
    let mut canonical = String::new();
    shape(&tree, ShapeContext::Root, &mut canonical);
    busbar_contract::redacted::sha256_hex(canonical.as_bytes())
}

#[test]
fn released_revisions_are_frozen_and_end_at_the_last_release() {
    for (index, (revision, _)) in RELEASED.iter().enumerate() {
        assert_eq!(
            *revision as usize,
            index + 1,
            "released revisions are consecutive from 1, one row per release"
        );
    }
    for (index, (_, digest)) in RELEASED.iter().enumerate() {
        assert!(
            RELEASED[..index]
                .iter()
                .all(|(_, earlier)| earlier != digest),
            "two released revisions cannot share one document shape ({digest})"
        );
    }
    let (release, served) = LAST_RELEASE;
    assert_eq!(
        RELEASED.last().map_or(0, |(revision, _)| *revision),
        served,
        "the newest released row is the revision {release} served"
    );
}

#[test]
fn the_unreleased_revision_is_the_last_release_plus_one_and_holds_the_current_shape() {
    let (revision, pinned) = UNRELEASED;
    let (release, served) = LAST_RELEASE;
    assert_eq!(
        revision,
        served + 1,
        "the unreleased revision is {release}'s revision ({served}) plus one, however many \
         changes the release carries"
    );
    assert_eq!(
        super::ADMIN_API_REVISION,
        revision,
        "ADMIN_API_REVISION is the unreleased revision; it does not move per change"
    );
    assert!(
        RELEASED.iter().all(|(_, released)| *released != pinned),
        "the unreleased revision cannot share a released document shape ({pinned})"
    );
    let digest = committed_shape_digest();
    assert_eq!(
        digest, pinned,
        "UNRELEASED: the committed openapi.json changed shape. Edit UNRELEASED's digest to \
         \"{digest}\" in the same commit; do not raise ADMIN_API_REVISION (description-only \
         changes never land here)"
    );
}

#[test]
fn prose_does_not_move_the_revision_but_shape_does() {
    let base = busbar_contract::json::parse_value(
        br#"{"info":{"version":"1"},"paths":{"/a":{"get":{"summary":"s","description":"d","parameters":[{"name":"x","description":"p"}]}}},"components":{"schemas":{"A":{"title":"A","description":"a","properties":{"description":{"type":"string","description":"m"}},"example":{"description":"e"}}}}}"#,
    )
    .unwrap();
    let reworded = busbar_contract::json::parse_value(
        br#"{"info":{"version":"2","description":"new"},"paths":{"/a":{"get":{"summary":"S2","description":"D2","parameters":[{"name":"x","description":"P2"}]}}},"components":{"schemas":{"A":{"title":"A2","description":"a2","properties":{"description":{"type":"string","description":"m2"}},"example":{"other":1}}}}}"#,
    )
    .unwrap();
    let grown = busbar_contract::json::parse_value(
        br#"{"info":{"version":"1"},"paths":{"/a":{"get":{"summary":"s","description":"d","parameters":[{"name":"x","description":"p"}]}}},"components":{"schemas":{"A":{"title":"A","description":"a","properties":{"description":{"type":"string","description":"m"},"added":{"type":"integer"}},"example":{"description":"e"}}}}}"#,
    )
    .unwrap();
    let renamed_member = busbar_contract::json::parse_value(
        br#"{"info":{"version":"1"},"paths":{"/a":{"get":{"summary":"s","description":"d","parameters":[{"name":"x","description":"p"}]}}},"components":{"schemas":{"A":{"title":"A","description":"a","properties":{"summary":{"type":"string","description":"m"}},"example":{"description":"e"}}}}}"#,
    )
    .unwrap();
    let of = |tree: &Value| {
        let mut out = String::new();
        shape(tree, ShapeContext::Root, &mut out);
        out
    };
    assert_eq!(of(&base), of(&reworded), "prose and info never move it");
    assert_ne!(of(&base), of(&grown), "an added member moves it");
    assert_ne!(
        of(&base),
        of(&renamed_member),
        "a member named like a prose keyword is shape"
    );
}

#[test]
fn named_components_are_shape_even_when_named_like_prose() {
    let of = |text: &str| {
        let tree = busbar_contract::json::parse_value(text.as_bytes()).unwrap();
        let mut out = String::new();
        shape(&tree, ShapeContext::Root, &mut out);
        out
    };
    for name in [
        "example",
        "examples",
        "description",
        "summary",
        "title",
        "properties",
    ] {
        let base = format!(
            r#"{{"components":{{"schemas":{{"{name}":{{"type":"string","description":"old","example":"a"}}}}}}}}"#
        );
        let reworded = base
            .replace("old", "new")
            .replace(r#""example":"a""#, r#""example":"b""#);
        let changed = base.replace(r#""type":"string""#, r#""type":"integer""#);
        assert_eq!(of(&base), of(&reworded), "{name}: annotations remain prose");
        assert_ne!(
            of(&base),
            of(&changed),
            "{name}: the component type is shape"
        );
        assert_ne!(
            of(&base),
            of(r#"{"components":{"schemas":{}}}"#),
            "{name}: the component exists"
        );
    }
    // Reusable responses and parameters are named component maps too.
    for map in [
        "responses",
        "parameters",
        "requestBodies",
        "headers",
        "securitySchemes",
        "links",
        "callbacks",
        "pathItems",
    ] {
        let base = format!(
            r##"{{"components":{{"{map}":{{"examples":{{"$ref":"#/components/{map}/A"}}}}}}}}"##
        );
        let changed = base.replace("/A", "/B");
        assert_ne!(of(&base), of(&changed), "{map}: a named reference is shape");
    }
    assert_eq!(
        of(r#"{"components":{"examples":{"sample":{"value":"old"}}}}"#),
        of(r#"{"components":{"examples":{"sample":{"value":"new"}}}}"#),
        "reusable examples remain prose"
    );
}

/// The declared-words guard (GENERIC-MEMBERS section 5.4) over the same committed document: green today, must
/// stay green.
#[path = "../../json/tests/declared_words_surface.rs"]
mod declared_words_surface;
