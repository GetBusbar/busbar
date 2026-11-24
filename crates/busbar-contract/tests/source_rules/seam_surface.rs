// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SEAM SURFACE (SEAM-SURFACE): `busbar-contract` is split into the plugin interface and the
//! host's own modules, and the split is real. Every module `lib.rs` declares states its side; the
//! host-side modules are exactly the listed ones; no plugin-facing source names a host-side module
//! (so a host-side type may change without touching the seam); and a host-side re-export module
//! holds no definition of its own (so naming it names only `abi/` definitions). A host-side home
//! holds definitions moved out of `abi/`, which re-exports them at the old path until it goes.

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use quote::ToTokens;

use crate::walk;

const SRC: &str = "crates/busbar-contract/src";

/// Core's own modules: their types are not part of the plugin interface.
const HOST_SIDE: &[&str] = &[
    "auth",
    "auth_calls",
    "conn",
    "framing_scope",
    "host_records",
    "observation",
    "services",
];

/// Core's names for definitions that still live in `abi/`: re-exports only.
const HOST_REEXPORTS: &[&str] = &["extensions", "measurement", "observe", "rendering"];

/// Core's names whose definitions moved out of `abi/` into them; `abi/` re-exports them at the
/// old path until it is deleted. A plugin-facing module may name one, as it may a re-export module.
const HOST_HOMES: &[&str] = &["digest", "route"];

const PLUGIN_MARK: &str = " PLUGIN INTERFACE: part of the seam a plugin builds against.";
const HOST_MARK: &str =
    " HOST-SIDE: core's own, not part of the plugin interface; a plugin-facing module never names it.";
const REEXPORT_MARK: &str =
    " HOST-SIDE RE-EXPORTS: core's names for definitions in `abi/`; holds no definition of its own.";
const HOME_MARK: &str =
    " HOST-SIDE HOME: core's own, moved out of `abi/`; not part of the plugin interface.";

fn docs(attrs: &[syn::Attribute]) -> Vec<String> {
    attrs
        .iter()
        .filter(|a| a.path().is_ident("doc"))
        .filter_map(|a| match &a.meta {
            syn::Meta::NameValue(syn::MetaNameValue {
                value:
                    syn::Expr::Lit(syn::ExprLit {
                        lit: syn::Lit::Str(s),
                        ..
                    }),
                ..
            }) => Some(s.value()),
            _ => None,
        })
        .collect()
}

#[test]
fn seam_surface_every_module_states_its_side() {
    let lib = walk::one(&format!("{SRC}/lib.rs"));
    let mut wrong = Vec::new();
    let mut seen = Vec::new();
    for item in &lib.file.items {
        let syn::Item::Mod(m) = item else { continue };
        if walk::is_cfg_test(&m.attrs) {
            continue;
        }
        let name = m.ident.to_string();
        let docs = docs(&m.attrs);
        let marks: Vec<&str> = [PLUGIN_MARK, HOST_MARK, REEXPORT_MARK, HOME_MARK]
            .into_iter()
            .filter(|mark| docs.iter().any(|d| d == mark))
            .collect();
        let want = if HOST_SIDE.contains(&name.as_str()) {
            HOST_MARK
        } else if HOST_HOMES.contains(&name.as_str()) {
            HOME_MARK
        } else if HOST_REEXPORTS.contains(&name.as_str()) {
            REEXPORT_MARK
        } else {
            PLUGIN_MARK
        };
        if marks != [want] {
            wrong.push(format!(
                "{}:{} mod {name} states {marks:?}, its side is \"///{want}\"",
                lib.rel,
                walk::line_of(m)
            ));
        }
        seen.push(name);
    }
    for listed in HOST_SIDE.iter().chain(HOST_REEXPORTS).chain(HOST_HOMES) {
        if !seen.iter().any(|s| s == listed) {
            wrong.push(format!("{SRC}/lib.rs declares no module {listed}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "every busbar-contract module states its side (seam or host):\n{}",
        wrong.join("\n")
    );
}

/// The module path a file under `src/` is, from its path.
fn module_of(rel: &str) -> Vec<String> {
    let inner = rel.strip_prefix(&format!("{SRC}/")).unwrap_or(rel);
    let inner = inner.strip_suffix(".rs").unwrap_or(inner);
    let mut path: Vec<String> = inner.split('/').map(str::to_string).collect();
    if path.last().is_some_and(|l| l == "mod" || l == "lib") {
        path.pop();
    }
    path
}

fn is_path_sep(toks: &[TokenTree], at: usize) -> bool {
    matches!(
        (toks.get(at), toks.get(at + 1)),
        (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b))) if a.as_char() == ':' && b.as_char() == ':'
    )
}

fn ident_at(toks: &[TokenTree], at: usize) -> Option<String> {
    match toks.get(at) {
        Some(TokenTree::Ident(i)) => Some(i.to_string()),
        _ => None,
    }
}

/// The crate-root modules a `crate::`/`super::` path at `at` names: one, or each entry of a brace
/// group.
fn root_names(toks: &[TokenTree], at: usize, module: &[String]) -> Vec<String> {
    let head = ident_at(toks, at);
    let is_super = head.as_deref() == Some("super");
    // How many modules below the crate root the path stands after its `crate`/`super` head.
    let mut depth = match head.as_deref() {
        Some("crate") => 0,
        Some("super") if !module.is_empty() => module.len() - 1,
        _ => return Vec::new(),
    };
    if !is_path_sep(toks, at + 1) {
        return Vec::new();
    }
    let mut next = at + 3;
    while is_super && ident_at(toks, next).as_deref() == Some("super") {
        if depth == 0 || !is_path_sep(toks, next + 1) {
            return Vec::new();
        }
        depth -= 1;
        next += 3;
    }
    if depth != 0 {
        return Vec::new();
    }
    match toks.get(next) {
        Some(TokenTree::Ident(i)) => vec![i.to_string()],
        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => {
            let entries: Vec<TokenTree> = g.stream().into_iter().collect();
            let mut names = Vec::new();
            let mut first = true;
            for t in &entries {
                match t {
                    TokenTree::Punct(p) if p.as_char() == ',' => first = true,
                    TokenTree::Ident(i) if first => {
                        names.push(i.to_string());
                        first = false;
                    }
                    _ => first = false,
                }
            }
            names
        }
        _ => Vec::new(),
    }
}

fn scan(ts: TokenStream, module: &[String], line_hint: usize, out: &mut Vec<(usize, String)>) {
    let toks: Vec<TokenTree> = ts.into_iter().collect();
    for (at, t) in toks.iter().enumerate() {
        if let TokenTree::Group(g) = t {
            scan(g.stream(), module, line_hint, out);
            continue;
        }
        for name in root_names(&toks, at, module) {
            if HOST_SIDE.contains(&name.as_str()) {
                let line = t.span().start().line;
                out.push((if line == 0 { line_hint } else { line }, name));
            }
        }
    }
}

fn scan_items(items: &[syn::Item], module: &mut Vec<String>, out: &mut Vec<(usize, String)>) {
    for item in items {
        let test_only = match item {
            syn::Item::Mod(m) => walk::is_cfg_test(&m.attrs),
            _ => walk::items(std::slice::from_ref(item)).is_empty(),
        };
        if test_only {
            continue;
        }
        if let syn::Item::Mod(m) = item {
            if let Some((_, inner)) = &m.content {
                module.push(m.ident.to_string());
                scan_items(inner, module, out);
                module.pop();
                continue;
            }
        }
        scan(item.to_token_stream(), module, walk::line_of(item), out);
    }
}

#[test]
fn seam_surface_plugin_facing_source_names_no_host_side_module() {
    let mut found = Vec::new();
    for source in walk::production(&[SRC]) {
        let mut module = module_of(&source.rel);
        let Some(top) = module.first().cloned() else {
            continue;
        };
        if top == "lib"
            || HOST_SIDE.contains(&top.as_str())
            || HOST_REEXPORTS.contains(&top.as_str())
            || HOST_HOMES.contains(&top.as_str())
        {
            continue;
        }
        let mut names = Vec::new();
        scan_items(&source.file.items, &mut module, &mut names);
        for (line, name) in names {
            found.push(format!(
                "{}:{line} (plugin-facing module {top}) names host-side crate::{name}",
                source.rel
            ));
        }
    }
    assert!(
        found.is_empty(),
        "a plugin-facing busbar-contract module names no host-side module; define the type on the \
         plugin side and let the host module re-export it:\n{}",
        found.join("\n")
    );
}

#[test]
fn seam_surface_host_reexport_modules_hold_no_definition() {
    let mut found = Vec::new();
    for source in walk::production(&[SRC]) {
        let module = module_of(&source.rel);
        if !module
            .first()
            .is_some_and(|top| HOST_REEXPORTS.contains(&top.as_str()))
        {
            continue;
        }
        for item in walk::items(&source.file.items) {
            if !matches!(item, syn::Item::Use(_)) {
                found.push(format!(
                    "{}:{} defines an item; a host-side re-export module only re-exports",
                    source.rel,
                    walk::line_of(item)
                ));
            }
        }
    }
    assert!(
        found.is_empty(),
        "a host-side re-export module holds no definition of its own:\n{}",
        found.join("\n")
    );
}
