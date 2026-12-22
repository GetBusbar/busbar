// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! S13 protocol-word-opaque (E01 phase 2, PM 08:50; owner rule D-CORE-KNOWS-KINDS): a provider-entry `protocol`
//! word (what a plane states as D_PROVIDER_PROTOCOL; core once called it by another
//! name, which its `plugins.yaml` entry states: [`ProtocolNames`]) is OPAQUE to core.
//! Core matches it byte for byte against another word a plugin stated, never against a word of its own: no
//! string literal is compared to a protocol word, whatever the literal says. S3 forbids the plugin words it knows
//! of (`plugins.yaml` vocabulary); S13 forbids the shape, so a word no `plugins.yaml` lists is caught too.
//!
//! A protocol-word expression is recognised by name (syn has no types): its last identifier (field, method or
//! path) is one of [`ProtocolNames::words`], or is `protocol` reached through one of [`PROVIDER_BASES`] (`provider.protocol`,
//! `entry.protocol()`); a list of them is one of [`ProtocolNames::lists`]. A finding is such an expression as an operand of
//! `==`/`!=` with a non-empty string literal on the other side, the receiver of `eq`/`ne`/`eq_ignore_ascii_case`/
//! `starts_with`/`ends_with`/`strip_prefix`/`strip_suffix` with a literal argument, the scrutinee of a `match` with
//! a string-literal arm, the first argument of `matches!` with a string literal after it, or a list of them
//! asked `contains` a literal. An empty literal (`== ""`, "no word") is not a word and is not a finding. Test code
//! is not scanned (the caller skips test files and modules; `#[test]`/`#[cfg(test)]` items are skipped here).

use proc_macro2::TokenStream;
use syn::parse::ParseStream;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Expr, ExprLit, Item, Lit, Member, Pat, Token};

use std::collections::BTreeSet;

use super::fleet::{parse_registry, Registry};
use super::{is_test, item_attrs};

/// Core's own names that hold one provider protocol word wherever they appear.
pub(crate) const KIND_WORD_NAMES: [&str; 3] = ["wire_format", "provider_protocol", "protocol_word"];
/// Core's own names that hold a list of provider protocol words.
pub(crate) const KIND_LIST_NAMES: [&str; 3] =
    ["provider_protocols", "protocol_words", "wire_formats"];

/// The names S13 reads as a protocol word or a list of them: core's own ([`KIND_WORD_NAMES`],
/// [`KIND_LIST_NAMES`]) plus every name a `plugins.yaml` entry states it once gave the word
/// (`protocol_word_names:`) or a list of them (`protocol_list_names:`), each also in its `provider_` form.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ProtocolNames {
    /// Names that hold one provider protocol word.
    pub words: BTreeSet<String>,
    /// Names that hold a list of provider protocol words.
    pub lists: BTreeSet<String>,
}

impl ProtocolNames {
    /// The names `registry` (a parsed `plugins.yaml`) states, with core's own.
    pub(crate) fn new(registry: &Registry) -> Self {
        let mut words = BTreeSet::new();
        let mut lists = BTreeSet::new();
        for entry in &registry.entries {
            stated(&entry.protocol_word_names, &mut words);
            stated(&entry.protocol_list_names, &mut lists);
        }
        words.extend(KIND_WORD_NAMES.iter().map(|n| (*n).to_string()));
        lists.extend(KIND_LIST_NAMES.iter().map(|n| (*n).to_string()));
        ProtocolNames { words, lists }
    }
}

/// Each name an entry states, and its `provider_` form.
fn stated(names: &[String], out: &mut BTreeSet<String>) {
    for name in names {
        out.insert(name.clone());
        out.insert(format!("provider_{name}"));
    }
}
/// Bases through which `protocol` is the provider entry's protocol word.
pub(crate) const PROVIDER_BASES: [&str; 8] = [
    "provider",
    "providers",
    "entry",
    "member",
    "member_cfg",
    "resolved",
    "library",
    "catalog",
];

/// Methods whose value is still their receiver's word: conversions, copies, case folds and unwraps.
const KEEPS_WORD: [&str; 23] = [
    "as_str",
    "as_ref",
    "as_deref",
    "as_bytes",
    "deref",
    "borrow",
    "into",
    "clone",
    "cloned",
    "copied",
    "to_string",
    "to_owned",
    "to_lowercase",
    "to_uppercase",
    "to_ascii_lowercase",
    "to_ascii_uppercase",
    "trim",
    "trim_start",
    "trim_end",
    "unwrap",
    "expect",
    "unwrap_or",
    "unwrap_or_default",
];

/// `expr` without the layers that keep its word: parentheses, `&`, `*`, `?`, `.await` and [`KEEPS_WORD`] calls.
fn bare(expr: &Expr) -> &Expr {
    match expr {
        Expr::MethodCall(m) if KEEPS_WORD.iter().any(|name| m.method == name) => bare(&m.receiver),
        Expr::Paren(p) => bare(&p.expr),
        Expr::Reference(r) => bare(&r.expr),
        Expr::Unary(u) => bare(&u.expr),
        Expr::Group(g) => bare(&g.expr),
        Expr::Try(t) => bare(&t.expr),
        Expr::Await(a) => bare(&a.base),
        _ => expr,
    }
}

/// The identifiers of an expression chain, outermost last (`a.b().c` is `a b c`).
fn chain(expr: &Expr, out: &mut Vec<String>) {
    match bare(expr) {
        Expr::Path(p) => {
            if let Some(last) = p.path.segments.last() {
                out.push(last.ident.to_string());
            }
        }
        Expr::Field(f) => {
            chain(&f.base, out);
            if let Member::Named(id) = &f.member {
                out.push(id.to_string());
            }
        }
        Expr::MethodCall(m) => {
            chain(&m.receiver, out);
            out.push(m.method.to_string());
        }
        _ => {}
    }
}

/// Whether `expr` holds one provider protocol word (one element of a list of them included).
pub(crate) fn is_word(expr: &Expr, names: &ProtocolNames) -> bool {
    if let Expr::Index(element) = bare(expr) {
        return is_list(&element.expr, names);
    }
    let mut chained = Vec::new();
    chain(expr, &mut chained);
    let Some(last) = chained.last() else {
        return false;
    };
    names.words.contains(last.as_str())
        || (last == "protocol"
            && chained[..chained.len() - 1]
                .iter()
                .any(|n| PROVIDER_BASES.contains(&n.as_str())))
}

/// Whether `expr` holds a list of provider protocol words.
fn is_list(expr: &Expr, names: &ProtocolNames) -> bool {
    let mut chained = Vec::new();
    chain(expr, &mut chained);
    chained
        .last()
        .is_some_and(|last| names.lists.contains(last.as_str()))
}

/// The non-empty string literal `expr` is, if it is one.
fn literal(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(s), ..
        }) => Some(s.value()).filter(|v| !v.is_empty()),
        Expr::Paren(p) => literal(&p.expr),
        Expr::Reference(r) => literal(&r.expr),
        Expr::Group(g) => literal(&g.expr),
        Expr::Call(c) => {
            // `Some("x")`
            let some = matches!(&*c.func, Expr::Path(p) if p.path.is_ident("Some"));
            c.args
                .first()
                .filter(|_| some && c.args.len() == 1)
                .and_then(literal)
        }
        _ => None,
    }
}

fn pat_literals(pat: &Pat, out: &mut Vec<String>) {
    match pat {
        Pat::Or(or) => or.cases.iter().for_each(|p| pat_literals(p, out)),
        Pat::Paren(p) => pat_literals(&p.pat, out),
        Pat::Reference(r) => pat_literals(&r.pat, out),
        Pat::TupleStruct(t) => t.elems.iter().for_each(|p| pat_literals(p, out)),
        Pat::Lit(l) => {
            if let Lit::Str(s) = &l.lit {
                if !s.value().is_empty() {
                    out.push(s.value());
                }
            }
        }
        _ => {}
    }
}

struct Scan<'n> {
    names: &'n ProtocolNames,
    hits: Vec<(usize, String)>,
}

impl Scan<'_> {
    fn hit(&mut self, line: usize, literal: &str, how: &str) {
        self.hits.push((
            line,
            format!("the protocol word is compared to \"{literal}\" in {how}"),
        ));
    }
}

impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if !is_test(item_attrs(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if !is_test(&node.attrs) {
            visit::visit_impl_item_fn(self, node);
        }
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_)) {
            let line = node.span().start().line;
            for (word, other) in [(&node.left, &node.right), (&node.right, &node.left)] {
                if is_word(word, self.names) {
                    if let Some(lit) = literal(other) {
                        self.hit(line, &lit, "a comparison");
                    }
                }
            }
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let method = node.method.to_string();
        let arg = node.args.first().and_then(literal);
        if let Some(lit) = arg {
            let line = node.span().start().line;
            let on_word = matches!(
                method.as_str(),
                "eq" | "ne"
                    | "eq_ignore_ascii_case"
                    | "starts_with"
                    | "ends_with"
                    | "strip_prefix"
                    | "strip_suffix"
            ) && is_word(&node.receiver, self.names);
            let on_list = method == "contains" && is_list(&node.receiver, self.names);
            if on_word || on_list {
                self.hit(line, &lit, &format!("`{method}`"));
            }
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        if is_word(&node.expr, self.names) {
            for arm in &node.arms {
                let mut found = Vec::new();
                pat_literals(&arm.pat, &mut found);
                for lit in found {
                    self.hit(arm.pat.span().start().line, &lit, "a match arm");
                }
            }
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_macro(&mut self, node: &'ast syn::Macro) {
        if node
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "matches")
        {
            let parsed = node.parse_body_with(|input: ParseStream| {
                let scrutinee: Expr = input.parse()?;
                input.parse::<Token![,]>()?;
                let pat = Pat::parse_multi_with_leading_vert(input)?;
                let _rest: TokenStream = input.parse()?;
                Ok((scrutinee, pat))
            });
            if let Ok((scrutinee, pat)) = parsed {
                if is_word(&scrutinee, self.names) {
                    let mut found = Vec::new();
                    pat_literals(&pat, &mut found);
                    for lit in found {
                        self.hit(node.span().start().line, &lit, "matches!");
                    }
                }
            }
        }
        visit::visit_macro(self, node);
    }
}

/// S13 over one parsed core file, `names` read from `plugins.yaml` ([`ProtocolNames::new`]).
pub(crate) fn protocol_literal_hits(
    file: &syn::File,
    names: &ProtocolNames,
) -> Vec<(usize, String)> {
    let mut scan = Scan {
        names,
        hits: Vec::new(),
    };
    scan.visit_file(file);
    scan.hits
}

/// `protocol-opaque`: S13 alone over core's tree (every Rust file of the repository but `dist/`, `target/` and
/// test code, as `core-boundary` scans it), so the rule gates on its own while the full boundary scan is still red.
pub(crate) fn protocol_opaque(root: &std::path::Path) -> super::Outcome {
    use super::core_scan::test_file;
    use super::{rel, rust_files, scan_source, sorted_entries};
    let yaml = std::fs::read_to_string(root.join("plugins.yaml"))
        .map_err(|error| format!("plugins.yaml: {error}"))?;
    let names = ProtocolNames::new(&parse_registry(&yaml));
    let mut files = Vec::new();
    for dir in sorted_entries(root)? {
        let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if matches!(name, "dist" | "target") || name.starts_with('.') {
            continue;
        }
        if dir.is_dir() {
            rust_files(&dir, &mut files)?;
        } else if dir.extension().is_some_and(|e| e == "rs") {
            files.push(dir);
        }
    }
    let mut texts = Vec::new();
    let mut test_modules = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file)
            .map_err(|error| format!("{}: {error}", rel(root, &file)))?;
        test_modules.extend(scan_source(&file, &text).test_modules);
        texts.push((file, text));
    }
    let mut findings = Vec::new();
    for (file, text) in texts {
        let relative = rel(root, &file);
        if test_file(std::path::Path::new(&relative))
            || test_modules.iter().any(|m| m.covers(&file))
        {
            continue;
        }
        let parsed = match syn::parse_file(&text) {
            Ok(parsed) => parsed,
            Err(error) => {
                findings.push(format!("{relative}: syn: {error} (S13 needs a parse)"));
                continue;
            }
        };
        if is_test(&parsed.attrs) {
            continue;
        }
        for (line, note) in protocol_literal_hits(&parsed, &names) {
            findings.push(format!(
                "{relative}:{line}: core branches on a provider protocol word: {note} (S13 protocol-word-opaque)"
            ));
        }
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names the repository's own `plugins.yaml` states: the shape tests below run on them, so a
    /// `plugins.yaml` that stops stating them turns those tests red.
    fn real_names() -> ProtocolNames {
        let yaml = std::fs::read_to_string(crate::repo_root().join("plugins.yaml"))
            .expect("plugins.yaml states the protocol word names (S13)");
        ProtocolNames::new(&parse_registry(&yaml))
    }

    fn hits_with(source: &str, names: &ProtocolNames) -> Vec<String> {
        let file = syn::parse_file(source).expect("parses");
        protocol_literal_hits(&file, names)
            .into_iter()
            .map(|(_, note)| note)
            .collect()
    }

    fn hits(source: &str) -> Vec<String> {
        hits_with(source, &real_names())
    }

    /// Guards the rule's shapes: every way of branching on one protocol word is a finding, whatever the word.
    #[test]
    fn every_literal_branch_on_a_protocol_word_is_found() {
        let found = hits(
            r#"
            fn f(p: &P, target: &T, dialects: &[&str]) {
                if p.dialect() == "any-word" {}
                if "other" != target.wire_format {}
                if provider.protocol.as_str() == "x" {}
                if entry.protocol().starts_with("y") {}
                if dialects.contains(&"z") {}
                match member.dialect { "a" | "b" => {}, _ => {} }
                let _ = matches!(provider_protocol, "c");
                if target.dialect.as_deref() == Some("d") {}
            }
            "#,
        );
        assert_eq!(found.len(), 9, "{found:#?}");
    }

    #[test]
    fn fix1_a_converted_or_indexed_protocol_word_is_still_one() {
        for branch in [
            r#"if provider.protocol.clone() == "x" {}"#,
            r#"match provider.protocol.to_ascii_lowercase().as_str() { "x" => {}, _ => {} }"#,
            r#"if provider.protocol()? == "x" {}"#,
            r#"if provider.protocol().await == "x" {}"#,
            r#"if provider_protocols[0] == "x" {}"#,
            r#"if provider_protocols[0].as_str() == "x" {}"#,
        ] {
            let found = hits(&format!("async fn f() {{ {branch} }}"));
            assert_eq!(found.len(), 1, "{branch}: {found:#?}");
        }
    }

    #[test]
    fn fix1_a_file_that_does_not_parse_is_a_finding() {
        let root = std::env::temp_dir().join(format!("busbar-s13-parse-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("crates/a/src")).expect("scratch tree");
        std::fs::write(root.join("plugins.yaml"), "plugins:\n").expect("registry");
        std::fs::write(root.join("crates/a/src/x.rs"), "fn f( {\n").expect("source");
        let found = protocol_opaque(&root).expect("scans");
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].starts_with("crates/a/src/x.rs: syn:"), "{found:?}");
    }

    /// Guards what is not a branch on a protocol word: an opaque comparison of two stated words, a check for no
    /// word, another `protocol` (a transport's, an ALPN id), and test code.
    #[test]
    fn opaque_matches_no_word_and_other_protocols_are_not_findings() {
        let found = hits(
            r#"
            fn f(p: &P, stated: &str, listener: &L) {
                if p.dialect() == stated {}
                if p.dialect().is_empty() || p.dialect() == "" {}
                if listener.protocol == "h2" {}
                if alpn_protocol() == Some("h2") {}
                if plane.dialects.contains(&word) {}
            }
            #[cfg(test)]
            mod tests {
                fn t(p: &P) { assert!(p.dialect() == "openai"); }
            }
            #[test]
            fn t2(p: &P) { let _ = p.wire_format == "x"; }
            "#,
        );
        assert!(found.is_empty(), "{found:#?}");
    }

    /// Guards that the names are data: a name only a `plugins.yaml` entry states (and its `provider_` form, and
    /// the list name it states) is a protocol word, and a registry stating none leaves only core's own names.
    #[test]
    fn a_name_a_plugins_yaml_entry_states_is_a_protocol_word() {
        let source = r#"
            fn f(p: &P, flavors: &[&str]) {
                if p.flavor == "x" {}
                if provider_flavor == "y" {}
                if flavors.contains(&"z") {}
            }
            "#;
        let stating = parse_registry(
            "plugins:\n  - repo: busbar-plane-x\n    kind: plane\n    protocol_word_names: [flavor]\n    protocol_list_names: [flavors]\n",
        );
        let found = hits_with(source, &ProtocolNames::new(&stating));
        assert_eq!(found.len(), 3, "{found:#?}");
        let silent = parse_registry("plugins:\n  - repo: busbar-plane-x\n    kind: plane\n");
        let found = hits_with(source, &ProtocolNames::new(&silent));
        assert!(found.is_empty(), "{found:#?}");
    }
}
