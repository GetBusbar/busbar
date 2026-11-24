// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DEAD LAYERS ARE GONE (C17 T1): the contract has no module that only forwards another
//! module's names, and no trait that nothing in production implements. A name listed here that
//! comes back is the layer coming back. (A trait with a test fake and no production implementor
//! is a layer the tests built for themselves.)

use crate::walk;

const SRC: &str = "crates/busbar-contract/src";

/// Root modules that only repeated another path.
const GONE_MODULES: &[(&str, &str)] = &[
    (
        "versions",
        "re-exported the artifact metadata crate's `versions`; callers name it directly",
    ),
    (
        "wire",
        "a fourth path to `transport::wire`, plus a frame cursor only a test read",
    ),
];

/// Items with no production implementor or caller: `(kind, name, what it was)`.
const GONE_ITEMS: &[(&str, &str, &str)] = &[
    (
        "trait",
        "PlaneAlloc",
        "the allocator trait no plane implemented",
    ),
    ("struct", "PlaneAllocBudget", "its error"),
    ("struct", "ScratchBytes", "the bytes it handed out"),
    (
        "trait",
        "ConnHandle",
        "the handle trait nothing implemented",
    ),
    ("struct", "Conn", "its wrapper"),
];

fn defined(item: &syn::Item) -> Option<(&'static str, String)> {
    match item {
        syn::Item::Struct(i) => Some(("struct", i.ident.to_string())),
        syn::Item::Trait(i) => Some(("trait", i.ident.to_string())),
        _ => None,
    }
}

#[test]
fn the_forwarding_modules_are_gone() {
    let lib = walk::one(&format!("{SRC}/lib.rs"));
    let mut found = Vec::new();
    for item in &lib.file.items {
        let syn::Item::Mod(m) = item else { continue };
        let name = m.ident.to_string();
        if let Some((_, what)) = GONE_MODULES.iter().find(|(n, _)| *n == name) {
            found.push(format!("lib.rs declares `{name}` ({what})"));
        }
    }
    assert!(found.is_empty(), "delete:\n{}", found.join("\n"));
}

#[test]
fn no_trait_without_a_production_implementor_comes_back() {
    let mut found = Vec::new();
    for source in walk::production(&[SRC]) {
        for item in walk::items(&source.file.items) {
            let Some((kind, name)) = defined(item) else {
                continue;
            };
            if let Some((_, _, what)) = GONE_ITEMS.iter().find(|(k, n, _)| *k == kind && *n == name)
            {
                found.push(format!(
                    "{}:{} defines {kind} {name} ({what})",
                    source.rel,
                    walk::line_of(item)
                ));
            }
        }
    }
    assert!(found.is_empty(), "delete:\n{}", found.join("\n"));
}
