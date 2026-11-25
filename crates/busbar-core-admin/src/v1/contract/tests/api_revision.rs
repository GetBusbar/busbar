// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `ADMIN_API_REVISION` moves with the shape of the committed admin API document, and only with it.

use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _, Value};

/// Every admin API revision and the structure digest of the committed `openapi.json` at it, oldest
/// first. When `api_revision_moves_with_the_document_shape` fails because the document changed
/// shape, raise `ADMIN_API_REVISION` by one and append one row with the digest the failure prints.
/// Never edit or remove a row: an old row is what an older engine reported.
const API_REVISION_DIGESTS: &[(u32, &str)] = &[
    (
        1,
        "1056059904688f1624efd1f074355e51a5d2c63c89d15e32feb2cc4ab9d25800",
    ),
    (
        2,
        "80315de24685e1fa65363fc5f0a77d48145c733bf83bd4d30de0be50e3719366",
    ),
    (
        3,
        "e7f2a92b5204a3d6c3b939e48360e5b472b428ea863ae0d6b851d9660309cdc6",
    ),
    (
        4,
        "16ec517e2e4da3818d653cd6a2cc9e808c3cf58a8d849afcf3f87fca5da5c87e",
    ),
    (
        5,
        "1f1ad6db7ea7620430363f0f47f2c007c825015297c4c7263700c89503452a24",
    ),
    (
        6,
        "8101d0794e1915f5a348ac3d1b4e5075fa8aede3748e73af4cbe36e005853c67",
    ),
    (
        7,
        "6eedd67293cb53e3b7a0347dadaf21dbafc8db840aea30f9ed6e14004ca743c4",
    ),
    (
        8,
        "2794b7639115089a62f25c7a3780ac9f02db01838ab50f0574046b55055c5846",
    ),
    (
        9,
        "5bc2e6e5b95671a1673418f85f41250c345734ab60c4b7f425a001932fb03372",
    ),
    (
        10,
        "51a868ff59c8de7e4ad98f575f128cda07aa15c2f5021d03fb31f28b2dd0a52b",
    ),
    (
        11,
        "4527854605a60948d457e02d89acb9f9eba59b4f9eb0062b3536966993def0a6",
    ),
    (
        12,
        "91ff28b6d18141c19bce3ed64755af6552a8df50936241bc69cb529c4d3011f3",
    ),
    (
        13,
        "26501233f2bc55ebefb1382177b6b86929ae7d386122f65cd1965bd7aa81c6a7",
    ),
    (
        14,
        "55a1d017db3d5c7b345e3da2dd906ba01c193d1abf2ba96084fcfec43880a2c2",
    ),
    (
        15,
        "a4ac5dcc5f9f1e458281aa7daefd0ccc2704391ee0376a58316a714557f58425",
    ),
    (
        16,
        "44db33669292109dc255fd61e465a25892a3926c1c301a5dd2676f95931744f7",
    ),
    (
        17,
        "fec6473fefe1a2dbaf62a2dcc7c28659312f060add0579b3afcfc582a9bf1f7f",
    ),
    (
        18,
        "8bcc627e9675ea55b7bd7a04cb3d6752fc8d8e815c9a707e636320cb1225727a",
    ),
    (
        19,
        "90fc9c556514cdff950decb7b451c5a07278e65a4271dcce33e3449e57506f66",
    ),
    (
        20,
        "375aaf17540531bebadd708b13b3bb4bf32737d67a95bd24c8c0f848a40c6ff8",
    ),
    (
        21,
        "081477071a2c47465e7010ecea8392224dcc6565135cc25b33e866220b97f14c",
    ),
    (
        22,
        "2bbe7bc18365bfb7bff91fcbf2551500a6aa2e339def55dfa9b9acac82b6c68e",
    ),
    (
        23,
        "06a0c0eca9eb4c8195a1273b26a4e06617efcb352e3f7a4a93c082506babf81a",
    ),
    (
        24,
        "cffc1177c7ab6c7bfd2a2cb168edf44ff584982630d2681282d7b71ac8d9e27a",
    ),
    (
        25,
        "bae58e0c80193e196751ccc70c2b67c55dec1cd2a2ae3c6f83aa52ec4710a39c",
    ),
    (
        26,
        "731248f5da9e8059f4fb3e0efd1e8871d7b67891fb640efcd5e946c5d7d9b007",
    ),
];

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
fn api_revision_moves_with_the_document_shape() {
    for (index, (revision, _)) in API_REVISION_DIGESTS.iter().enumerate() {
        assert_eq!(
            *revision as usize,
            index + 1,
            "revisions are consecutive from 1, one row each"
        );
    }
    for (index, (_, digest)) in API_REVISION_DIGESTS.iter().enumerate() {
        assert!(
            API_REVISION_DIGESTS[..index]
                .iter()
                .all(|(_, earlier)| earlier != digest),
            "two revisions cannot share one document shape ({digest})"
        );
    }
    let (revision, pinned) = API_REVISION_DIGESTS
        .last()
        .expect("at least revision 1 is pinned");
    assert_eq!(
        *revision,
        super::ADMIN_API_REVISION,
        "ADMIN_API_REVISION is the newest pinned revision"
    );
    let digest = committed_shape_digest();
    assert_eq!(
        digest,
        *pinned,
        "API_REVISION_DIGESTS: the committed openapi.json changed shape since revision {revision}. \
         Raise ADMIN_API_REVISION to {next} and append ({next}, \"{digest}\") to \
         API_REVISION_DIGESTS (description-only changes never land here)",
        next = revision + 1,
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
