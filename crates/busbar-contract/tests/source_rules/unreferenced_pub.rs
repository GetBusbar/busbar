// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! NO PUB ITEM WITHOUT A PRODUCT CALLER (C17): a `pub` free item or inherent method, in the
//! contract files listed here, whose name no production source (the crates; `dist` holds only test files, test
//! paths and `#[cfg(test)]` items left out) mentions anywhere else is dead: only a test names it,
//! or nobody does. Delete it with its tests. A name that is genuinely wanted without a core
//! caller goes in `ALLOW` with the reason; the list only shrinks. The other contract files are not
//! read by this rule yet: a file joins `CHECKED` when its dead items are gone.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::TokenTree;

use crate::walk;

const SRC: &str = "crates/busbar-contract/src";

/// Production source: the contract and every other core crate.
const ROOTS: &[&str] = &["crates"];

/// The contract files whose dead items are gone (or tracked in `ALLOW`).
const CHECKED: &[&str] = &[
    "plane.rs",
    "crates/busbar-plugin-sdk/src/jsonrpc.rs",
    "export_calls.rs",
    "operation.rs",
    "crates/busbar-plugin-sdk/src/media.rs",
    "grammar.rs",
    "crates/busbar-plugin-sdk/src/net.rs",
    "services.rs",
    "crates/busbar-plugin-sdk/src/section.rs",
    "header.rs",
    "export_stream.rs",
    "kept/off_path.rs",
    "kinds/codes.rs",
    "secret_ref.rs",
    "secret_fields.rs",
    "caps/hold.rs",
    "caps/usage.rs",
    "secret.rs",
    "records.rs",
    "host_records.rs",
    "host_records/conditional.rs",
];

/// `(file, name, why)`: names that stay without a core caller, or whose owner has not cut them
/// yet. SHRINK-ONLY: a row whose item is gone or now has a caller fails the rule until it is removed.
const ALLOW: &[(&str, &str, &str)] = &[
    // The plugin interface: named by plugin repositories, not by core.
    (
        "crates/busbar-plugin-sdk/src/jsonrpc.rs",
        "PARSE_ERROR",
        "plugin interface",
    ),
    (
        "crates/busbar-plugin-sdk/src/jsonrpc.rs",
        "error_body",
        "plugin interface",
    ),
    (
        "crates/busbar-plugin-sdk/src/jsonrpc.rs",
        "origin_admitted",
        "plugin interface",
    ),
    (
        "crates/busbar-plugin-sdk/src/jsonrpc.rs",
        "result_bytes",
        "plugin interface",
    ),
    (
        "crates/busbar-plugin-sdk/src/jsonrpc.rs",
        "error_bytes",
        "plugin interface",
    ),
    (
        "crates/busbar-plugin-sdk/src/jsonrpc.rs",
        "request_bytes",
        "plugin interface",
    ),
    (
        "crates/busbar-plugin-sdk/src/jsonrpc.rs",
        "read_response",
        "plugin interface: busbar-plane-mcp plane-tools/src/line.rs:222",
    ),
    (
        "crates/busbar-plugin-sdk/src/net.rs",
        "dns_name_is_internal",
        "plugin interface",
    ),
    (
        "crates/busbar-plugin-sdk/src/section.rs",
        "split_section",
        "plugin interface",
    ),
    (
        "crates/busbar-plugin-sdk/src/section.rs",
        "MEMBER_PROGRAM",
        "named by a doc link in conn.rs, which another task holds",
    ),
    (
        "header.rs",
        "is_legal_header_value",
        "named in a busbar-auth-header doc comment",
    ),
    // Security and caps files: cut by their own tasks (C17 T3), not this one.
    ("secret_ref.rs", "resolve_template", "C17 T3"),
    ("secret_ref.rs", "reference_for_role", "C17 T3"),
    ("secret_fields.rs", "resolve_declared", "C17 T3"),
    ("caps/hold.rs", "with_admitted_call", "C17 T3"),
    ("caps/hold.rs", "accrue_child", "C17 T3"),
    ("caps/hold.rs", "METER_DISPUTED", "C17 T3"),
    ("caps/hold.rs", "DOWNGRADED", "C17 T3"),
    ("caps/hold.rs", "is_clean", "C17 T3"),
    ("caps/usage.rs", "is_reported", "C17 T3"),
    // Money records: cut by their own task (C17 T4).
    ("records.rs", "tokens_for", "C17 T4"),
    ("records.rs", "total_where", "C17 T4"),
    ("records.rs", "is_governed", "C17 T4"),
    ("host_records.rs", "RETENTION_TERMINAL_ONLY", "C17 T4"),
    ("host_records/conditional.rs", "encode_result", "C17 T4"),
    ("host_records/conditional.rs", "read_result", "C17 T4"),
];

fn is_pub(vis: &syn::Visibility) -> bool {
    !matches!(vis, syn::Visibility::Inherited)
}

/// The names of the `pub` free items and inherent members `item` defines.
fn defined(item: &syn::Item) -> Vec<String> {
    let mut out = Vec::new();
    match item {
        syn::Item::Fn(i) if is_pub(&i.vis) => out.push(i.sig.ident.to_string()),
        syn::Item::Const(i) if is_pub(&i.vis) => out.push(i.ident.to_string()),
        syn::Item::Static(i) if is_pub(&i.vis) => out.push(i.ident.to_string()),
        syn::Item::Struct(i) if is_pub(&i.vis) => out.push(i.ident.to_string()),
        syn::Item::Enum(i) if is_pub(&i.vis) => out.push(i.ident.to_string()),
        syn::Item::Trait(i) if is_pub(&i.vis) => out.push(i.ident.to_string()),
        syn::Item::Type(i) if is_pub(&i.vis) => out.push(i.ident.to_string()),
        syn::Item::Impl(i) if i.trait_.is_none() => {
            for member in &i.items {
                match member {
                    syn::ImplItem::Fn(f) if is_pub(&f.vis) => out.push(f.sig.ident.to_string()),
                    syn::ImplItem::Const(c) if is_pub(&c.vis) => out.push(c.ident.to_string()),
                    _ => {}
                }
            }
        }
        _ => {}
    }
    out
}

/// `(file, name)` of every checked pub item whose name appears exactly once in production source.
fn unreferenced() -> BTreeSet<(String, String)> {
    let sources = walk::production(ROOTS);
    let mut mentions: BTreeMap<String, usize> = BTreeMap::new();
    for source in &sources {
        for item in walk::items(&source.file.items) {
            for token in walk::tokens(item) {
                if let TokenTree::Ident(ident) = token {
                    *mentions.entry(ident.to_string()).or_default() += 1;
                }
            }
        }
    }
    let mut found = BTreeSet::new();
    for file in CHECKED {
        // A file the contract re-exports from busbar-plugin-sdk (shared helpers live once, there) is named by its
        // repository path; the rest by their path under the contract's `src`.
        let rel = if file.starts_with("crates/") {
            file.to_string()
        } else {
            format!("{SRC}/{file}")
        };
        let source = sources
            .iter()
            .find(|s| s.rel == rel)
            .unwrap_or_else(|| panic!("{rel} is not production source: drop it from CHECKED"));
        for item in walk::items(&source.file.items) {
            for name in defined(item) {
                if mentions.get(&name).copied().unwrap_or(0) <= 1 {
                    found.insert((file.to_string(), name));
                }
            }
        }
    }
    found
}

#[test]
fn no_unreferenced_pub_items() {
    let allowed: BTreeSet<(String, String)> = ALLOW
        .iter()
        .map(|(f, n, _)| (f.to_string(), n.to_string()))
        .collect();
    let new: Vec<String> = unreferenced()
        .difference(&allowed)
        .map(|(f, n)| format!("{f}: {n}"))
        .collect();
    assert!(
        new.is_empty(),
        "pub items nothing in production names (delete them and their tests, or give `ALLOW` the reason):\n{}",
        new.join("\n")
    );
}

#[test]
fn the_unreferenced_pub_allow_list_only_shrinks() {
    let found = unreferenced();
    let stale: Vec<String> = ALLOW
        .iter()
        .filter(|(f, n, _)| !found.contains(&(f.to_string(), n.to_string())))
        .map(|(f, n, why)| format!("{f}: {n} ({why})"))
        .collect();
    assert!(
        stale.is_empty(),
        "these `ALLOW` rows are gone or now have a caller; remove them:\n{}",
        stale.join("\n")
    );
}
