// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Reading core's production source as parsed Rust: the files, the items a test build alone

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use syn::parse::Parser;
use syn::visit::Visit;
use syn::visit_mut::{self, VisitMut};

/// The repository root.
pub fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// One parsed production source file, by its repo-relative path.
pub struct Source {
    pub rel: String,
    pub file: syn::File,
}

/// A crate directory under `crates/` that holds a plugin, not core. Core never tests plugins.
pub fn is_plugin_crate(rel: &str) -> bool {
    rel.starts_with("crates/busbar-plane-")
}

/// A path that is test, bench or example code by where it lives.
pub fn is_test_path(rel: &str) -> bool {
    rel.contains("/tests/")
        || rel.ends_with("/tests.rs")
        || rel.ends_with("_tests.rs")
        || rel.contains("/benches/")
        || rel.contains("/examples/")
}

/// `#[cfg(test)]` (alone, or as its own top-level ident directly inside `all(..)`).
pub fn is_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| {
        if !a.path().is_ident("cfg") {
            return false;
        }
        let syn::Meta::List(list) = &a.meta else {
            return false;
        };
        let mut toks = list.tokens.clone().into_iter();
        match (toks.next(), toks.next(), toks.next()) {
            (Some(TokenTree::Ident(i)), None, _) => i == "test",
            (Some(TokenTree::Ident(all)), Some(TokenTree::Group(g)), None) if all == "all" => g
                .stream()
                .into_iter()
                .any(|t| matches!(t, TokenTree::Ident(i) if i == "test")),
            _ => false,
        }
    })
}

#[test]
fn is_cfg_test_reads_the_test_ident_not_a_substring() {
    let cfg = |src: &str| {
        let item: syn::ItemFn = syn::parse_str(&format!("#[cfg({src})] fn f() {{}}")).unwrap();
        is_cfg_test(&item.attrs)
    };
    assert!(cfg("test"));
    assert!(cfg("all(test, unix)"));
    assert!(!cfg("all(unix, feature = \"attestation\")"));
    assert!(!cfg("all(unix, not(test))"));
    assert!(!cfg("not(test)"));
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
    for entry in entries {
        let entry = entry.unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
        let p = entry.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target") {
                continue;
            }
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

/// The files `file` declares as `#[cfg(test)] mod x;`, as repo-relative paths.
fn cfg_test_module_files(rel: &str, file: &syn::File) -> Vec<String> {
    let path = Path::new(rel);
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    let parent = path.parent().unwrap_or(Path::new(""));
    let mod_dir = if matches!(stem, "mod" | "lib" | "main") {
        parent.to_path_buf()
    } else {
        parent.join(stem)
    };
    let mut out = Vec::new();
    for item in &file.items {
        let syn::Item::Mod(m) = item else { continue };
        if m.content.is_some() || !is_cfg_test(&m.attrs) {
            continue;
        }
        let explicit = m.attrs.iter().find_map(|a| {
            if !a.path().is_ident("path") {
                return None;
            }
            let syn::Meta::NameValue(nv) = &a.meta else {
                return None;
            };
            match &nv.value {
                syn::Expr::Lit(syn::ExprLit {
                    lit: syn::Lit::Str(s),
                    ..
                }) => Some(s.value()),
                _ => None,
            }
        });
        let name = m.ident.to_string();
        let candidates = match explicit {
            Some(p) => vec![parent.join(p)],
            None => vec![
                mod_dir.join(format!("{name}.rs")),
                mod_dir.join(&name).join("mod.rs"),
            ],
        };
        for c in candidates {
            out.push(c.to_string_lossy().replace('\\', "/"));
        }
    }
    out
}

/// Every production `.rs` under `roots` (repo-relative directories): test paths, files declared
pub fn production(roots: &[&str]) -> Vec<Source> {
    let repo = repo();
    let mut parsed = Vec::new();
    for root in roots {
        let mut files = Vec::new();
        rust_files(&repo.join(root), &mut files);
        let before = parsed.len();
        for f in files {
            let rel = f
                .strip_prefix(&repo)
                .unwrap_or(&f)
                .to_string_lossy()
                .replace('\\', "/");
            if is_test_path(&rel) || is_plugin_crate(&rel) {
                continue;
            }
            let text = std::fs::read_to_string(&f).unwrap_or_else(|e| panic!("{rel}: {e}"));
            let file = parse_source(&text).unwrap_or_else(|e| panic!("{rel}: {e}"));
            parsed.push(Source { rel, file });
        }
        assert!(parsed.len() > before, "{root} holds no production source");
    }
    let test_files: BTreeSet<String> = parsed
        .iter()
        .flat_map(|s| cfg_test_module_files(&s.rel, &s.file))
        .collect();
    parsed.retain(|s| !test_files.contains(&s.rel));
    parsed
}

/// A source file parsed, each `abi_struct!` and `impl_one!` invocation's contents read in place (the
/// macros state plain items; left alone, syn keeps them as one opaque token run no rule looks into).
pub fn parse_source(text: &str) -> syn::Result<syn::File> {
    let mut file = syn::parse_file(text)?;
    let mut splice = Splice(Ok(()));
    splice.visit_file_mut(&mut file);
    splice.0.map(|()| file)
}

/// The macros whose tokens are the items they emit, unchanged.
const TRANSPARENT: [&str; 2] = ["abi_struct", "impl_one"];

fn transparent(attrs: &[syn::Attribute], mac: &syn::Macro) -> bool {
    !is_cfg_test(attrs)
        && mac
            .path
            .segments
            .last()
            .is_some_and(|s| TRANSPARENT.iter().any(|name| s.ident == name))
}

fn all<T: syn::parse::Parse>(input: syn::parse::ParseStream) -> syn::Result<Vec<T>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        out.push(input.parse()?);
    }
    Ok(out)
}

/// Replaces each transparent macro by what it holds, wherever items, members or statements sit
/// (inline modules, function bodies and nested invocations included).
struct Splice(syn::Result<()>);

impl Splice {
    fn within<T>(
        &mut self,
        list: &mut Vec<T>,
        held: fn(&T) -> Option<&syn::Macro>,
        parse: fn(syn::parse::ParseStream) -> syn::Result<Vec<T>>,
    ) {
        let mut out = Vec::with_capacity(list.len());
        for one in list.drain(..) {
            let Some(mac) = held(&one) else {
                out.push(one);
                continue;
            };
            match parse.parse2(mac.tokens.clone()) {
                Ok(mut inner) => {
                    self.within(&mut inner, held, parse);
                    out.extend(inner);
                }
                Err(error) => self.0 = Err(error),
            }
        }
        *list = out;
    }

    fn items(&mut self, items: &mut Vec<syn::Item>) {
        fn held(item: &syn::Item) -> Option<&syn::Macro> {
            match item {
                syn::Item::Macro(m) if m.ident.is_none() && transparent(&m.attrs, &m.mac) => {
                    Some(&m.mac)
                }
                _ => None,
            }
        }
        self.within(items, held, all);
    }
}

impl VisitMut for Splice {
    fn visit_file_mut(&mut self, file: &mut syn::File) {
        self.items(&mut file.items);
        visit_mut::visit_file_mut(self, file);
    }
    fn visit_item_mod_mut(&mut self, m: &mut syn::ItemMod) {
        if let Some((_, items)) = &mut m.content {
            self.items(items);
        }
        visit_mut::visit_item_mod_mut(self, m);
    }
    fn visit_item_impl_mut(&mut self, i: &mut syn::ItemImpl) {
        fn held(item: &syn::ImplItem) -> Option<&syn::Macro> {
            match item {
                syn::ImplItem::Macro(m) if transparent(&m.attrs, &m.mac) => Some(&m.mac),
                _ => None,
            }
        }
        self.within(&mut i.items, held, all);
        visit_mut::visit_item_impl_mut(self, i);
    }
    fn visit_item_trait_mut(&mut self, t: &mut syn::ItemTrait) {
        fn held(item: &syn::TraitItem) -> Option<&syn::Macro> {
            match item {
                syn::TraitItem::Macro(m) if transparent(&m.attrs, &m.mac) => Some(&m.mac),
                _ => None,
            }
        }
        self.within(&mut t.items, held, all);
        visit_mut::visit_item_trait_mut(self, t);
    }
    fn visit_block_mut(&mut self, block: &mut syn::Block) {
        fn held(stmt: &syn::Stmt) -> Option<&syn::Macro> {
            match stmt {
                syn::Stmt::Macro(m) if transparent(&m.attrs, &m.mac) => Some(&m.mac),
                _ => None,
            }
        }
        self.within(&mut block.stmts, held, syn::Block::parse_within);
        visit_mut::visit_block_mut(self, block);
    }
}

#[test]
fn a_transparent_macro_is_read_wherever_it_sits() {
    let file = parse_source(
        "impl_one! { struct A { x: u8 } abi_struct! { struct B { x: u8 } } }\n\
         mod m { busbar_engine::impl_one! { impl C { crate::impl_one! { fn d(&self) {} } } } }\n\
         trait T { impl_one! { fn e(&self) {} } }\n\
         fn f() { struct G; impl Drop for G { impl_one! { fn drop(&mut self) {} } } }\n\
         #[cfg(test)] impl_one! { struct Hidden; }\n\
         macro_rules! impl_one { ($($t:tt)*) => { $($t)* }; }\n",
    )
    .expect("parses");
    struct Seen(Vec<String>);
    impl<'ast> Visit<'ast> for Seen {
        fn visit_item_struct(&mut self, s: &'ast syn::ItemStruct) {
            self.0.push(s.ident.to_string());
        }
        fn visit_signature(&mut self, s: &'ast syn::Signature) {
            self.0.push(s.ident.to_string());
        }
    }
    let mut seen = Seen(Vec::new());
    seen.visit_file(&file);
    assert_eq!(seen.0, ["A", "B", "d", "e", "f", "G", "drop"]);
    assert!(parse_source("impl_one! { struct }").is_err());
}

/// One named file, parsed. It must exist.
pub fn one(rel: &str) -> Source {
    let text = std::fs::read_to_string(repo().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
    let file = parse_source(&text).unwrap_or_else(|e| panic!("{rel}: {e}"));
    Source {
        rel: rel.to_string(),
        file,
    }
}

/// The items a non-test build compiles, inline modules flattened.
pub fn items(items: &[syn::Item]) -> Vec<&syn::Item> {
    let mut out = Vec::new();
    for item in items {
        let attrs: &[syn::Attribute] = match item {
            syn::Item::Fn(i) => &i.attrs,
            syn::Item::Impl(i) => &i.attrs,
            syn::Item::Mod(i) => &i.attrs,
            syn::Item::Struct(i) => &i.attrs,
            syn::Item::Enum(i) => &i.attrs,
            syn::Item::Const(i) => &i.attrs,
            syn::Item::Static(i) => &i.attrs,
            syn::Item::Trait(i) => &i.attrs,
            syn::Item::Type(i) => &i.attrs,
            syn::Item::Use(i) => &i.attrs,
            syn::Item::Macro(i) => &i.attrs,
            _ => &[],
        };
        if is_cfg_test(attrs) {
            continue;
        }
        if let syn::Item::Mod(m) = item {
            if let Some((_, inner)) = &m.content {
                out.extend(self::items(inner));
                continue;
            }
        }
        out.push(item);
    }
    out
}

/// The flattened tokens of `t`, groups opened in place (each group's delimiter is not a token).
pub fn tokens(t: &impl ToTokens) -> Vec<TokenTree> {
    fn flatten(ts: TokenStream, out: &mut Vec<TokenTree>) {
        for tt in ts {
            match &tt {
                TokenTree::Group(g) => {
                    out.push(tt.clone());
                    flatten(g.stream(), out);
                }
                _ => out.push(tt),
            }
        }
    }
    let mut out = Vec::new();
    flatten(t.to_token_stream(), &mut out);
    out
}

/// The identifiers among `toks`, as strings.
pub fn idents(toks: &[TokenTree]) -> Vec<String> {
    toks.iter()
        .filter_map(|t| match t {
            TokenTree::Ident(i) => Some(i.to_string()),
            _ => None,
        })
        .collect()
}

/// The 1-based line `t` starts on.
pub fn line_of(t: &impl syn::spanned::Spanned) -> usize {
    t.span().start().line
}

/// Every named field of a struct or of an enum's struct variants, with the type's name it sits in.
pub fn named_fields(item: &syn::Item) -> Vec<(String, &syn::Field)> {
    let mut out = Vec::new();
    match item {
        syn::Item::Struct(s) => {
            if let syn::Fields::Named(n) = &s.fields {
                for f in &n.named {
                    out.push((s.ident.to_string(), f));
                }
            }
        }
        syn::Item::Enum(e) => {
            for v in &e.variants {
                if let syn::Fields::Named(n) = &v.fields {
                    for f in &n.named {
                        out.push((e.ident.to_string(), f));
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// A rule over a deleted file can never fail, so every repository path a rule here names must exist.
#[test]
fn every_path_a_rule_names_exists() {
    let mut rules = Vec::new();
    rust_files(
        &repo().join("crates/busbar-contract/tests/source_rules"),
        &mut rules,
    );
    let mut named = 0;
    let mut missing = Vec::new();
    for rule in rules {
        let text = std::fs::read_to_string(&rule).expect("a rule file");
        let file = syn::parse_file(&text).expect("a rule file parses");
        for token in tokens(&file) {
            let TokenTree::Literal(literal) = token else {
                continue;
            };
            let literal = literal.to_string();
            let path = literal.trim_matches('"');
            let whole = [".rs", ".md", ".toml", "/", "/src"]
                .iter()
                .any(|end| path.ends_with(end));
            if !path.starts_with("crates/") || !whole || path.contains(['{', ' ', '\\']) {
                continue;
            }
            named += 1;
            if !repo().join(path).exists() {
                missing.push(format!("{}: {path}", rule.display()));
            }
        }
    }
    assert!(named > 20, "found only {named} paths: the reader is broken");
    assert!(
        missing.is_empty(),
        "these rules name files that are gone; point them at the live code or delete them:\n{}",
        missing.join("\n")
    );
}
