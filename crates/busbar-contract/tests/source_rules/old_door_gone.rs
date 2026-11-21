// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE OLD DOOR IS GONE (OLD-DOOR-RETIRE): the only loadable entry is the MIN-3 `busbar_plugin`
//! header (`busbar-ffi`), so no production source defines the old door's entry point, the host
//! tables it handed a plugin at `open`, or the linked auth rows opened through it. A name listed
//! here that comes back is the old interface coming back.

use crate::walk;

/// The old door's items, by kind and name, and what each was.
const GONE: &[(&str, &str, &str)] = &[
    (
        "type",
        "DoorFn",
        "the old door entry point a plugin exported",
    ),
    (
        "struct",
        "HostTables",
        "the host tables the old door handed `open`",
    ),
    ("type", "WakeFn", "the old door's wake slot in `HostTables`"),
    ("struct", "HostSlots", "the old door's host services table"),
    ("struct", "ConnectorSlots", "the old door's connector table"),
    ("struct", "IoSlots", "the old door's host I/O table"),
    (
        "type",
        "AuthDoor",
        "the door a linked auth row was opened through",
    ),
    ("type", "LinkedAuth", "a linked auth row of the old door"),
    (
        "fn",
        "install_linked",
        "the install of the old door's linked auth rows",
    ),
    (
        "enum",
        "LinkedRow",
        "the old door's linked rows handed the registry build",
    ),
];

fn defined(item: &syn::Item) -> Option<(&'static str, String)> {
    match item {
        syn::Item::Type(i) => Some(("type", i.ident.to_string())),
        syn::Item::Struct(i) => Some(("struct", i.ident.to_string())),
        syn::Item::Enum(i) => Some(("enum", i.ident.to_string())),
        syn::Item::Fn(i) => Some(("fn", i.sig.ident.to_string())),
        _ => None,
    }
}

#[test]
fn no_production_source_defines_the_old_door() {
    let mut found = Vec::new();
    for source in walk::production(&["crates", "dist"]) {
        for item in walk::items(&source.file.items) {
            let Some((kind, name)) = defined(item) else {
                continue;
            };
            if let Some((_, _, what)) = GONE.iter().find(|(k, n, _)| *k == kind && *n == name) {
                found.push(format!(
                    "{}:{} defines {kind} {name} ({what})",
                    source.rel,
                    walk::line_of(item)
                ));
            }
        }
    }
    assert!(
        found.is_empty(),
        "the old door interface is retired; delete:\n{}",
        found.join("\n")
    );
}
