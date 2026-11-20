// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A REGISTRATION'S OWN `hooks:` IS CORE'S AT READ (DESIGN-REVIEW M4, PL-I-24): the document reader
//! takes it off every registration of a plane's block, at the registration pointers the plane's
//! admitted describe declares (`D_UPSTREAM_PATH`, carried by the read's grammar), before the block
//! reaches the plane. Core judges each reference against the top-level `hooks:` map exactly as it
//! judges the block's section-level `hooks:`. Core names no plane and no registration word: the
//! pointer is the plane's.

use super::*;
use crate::config::grammar::{Item, ItemKind, Standing};
use crate::config::resolve;
use busbar_contract::yaml::ValueExt as _;
use std::collections::HashMap;

const BASE: &str = "providers: {}\n";

/// A plane instance `xyz` written under its root term `rk`, whose describe puts its registrations
/// at `/regs/*`.
fn grammar(paths: &[&str]) -> Grammar {
    Grammar::new(Default::default(), Default::default(), Vec::new())
        .with_items(vec![Item {
            kind: ItemKind::Section,
            name: "xyz".to_owned(),
            module: "plane-xyz".to_owned(),
            image: "linked".to_owned(),
            standing: Standing::Counts,
        }])
        .with_section_keys([("rk".to_owned(), "xyz".to_owned())])
        .with_registration_paths([(
            "xyz".to_owned(),
            paths.iter().map(|p| (*p).to_owned()).collect(),
        )])
}

const DOC: &str =
    "rk:\n  hooks: []\n  regs:\n    a: { target: \"https://a.example\", hooks: [h] }\n    \
                   b: { target: \"https://b.example\" }\n  greeting: hi\n";

#[test]
fn a_registrations_own_hooks_never_reach_the_plane() {
    let deploy = deploy_from_yaml_str(&format!("{DOC}{BASE}"), &grammar(&["/regs/*"]))
        .expect("a registration that attaches hooks loads");
    let block = &deploy.instance_sections["xyz"];
    let a = block
        .get("regs")
        .and_then(|regs| regs.get("a"))
        .expect("the registration stays in the plane's block");
    assert!(
        a.get("hooks").is_none(),
        "the plane's block carries no registration `hooks`: {block:?}"
    );
    assert_eq!(
        a.get("target").and_then(|t| t.as_str()),
        Some("https://a.example"),
        "every other word of the registration reaches the plane"
    );
    assert_eq!(block.get("greeting").and_then(|g| g.as_str()), Some("hi"));
}

#[test]
fn a_registrations_hook_reference_is_judged_against_the_top_level_hooks() {
    let deploy =
        deploy_from_yaml_str(&format!("{DOC}{BASE}"), &grammar(&["/regs/*"])).expect("parses");
    let errors = resolve(&deploy, &HashMap::new())
        .expect_err("a registration naming an undefined hook is refused, never dropped");
    assert!(
        errors.iter().any(|e| e.contains("rk/a")
            && e.contains("`h`")
            && e.contains("top-level `hooks:` map")),
        "{errors:?}"
    );
}

#[test]
fn a_registrations_hooks_that_are_no_list_of_names_are_refused_at_read() {
    let text = format!("rk:\n  regs:\n    a: {{ target: x, hooks: h }}\n{BASE}");
    let error = deploy_from_yaml_str(&text, &grammar(&["/regs/*"]))
        .expect_err("a malformed registration `hooks` is refused, never handed on")
        .to_string();
    assert!(
        error.contains("rk/regs/a") && error.contains("must be a list of hook names"),
        "{error}"
    );
}

#[test]
fn a_plane_that_declares_no_registration_path_keeps_its_block_whole() {
    let deploy = deploy_from_yaml_str(&format!("{DOC}{BASE}"), &grammar(&[])).expect("parses");
    let a = deploy.instance_sections["xyz"]
        .get("regs")
        .and_then(|regs| regs.get("a"))
        .expect("the entry is the plane's");
    assert!(
        a.get("hooks").is_some(),
        "core takes nothing off a block the plane declared no registrations in"
    );
}
