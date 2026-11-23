// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! S13 protocol-word-opaque (E01 phase 2, PM 08:50; owner rule D-CORE-KNOWS-KINDS): a provider-entry `protocol`
//! word (what a plane states as D_PROVIDER_PROTOCOL; core once called it by another
//! name, still recognised through [`WORD_NAMES`] and [`LIST_NAMES`]) is OPAQUE to core.
//! Core matches it byte for byte against another word a plugin stated, never against a word of its own: no
//! string literal is compared to a protocol word, whatever the literal says. S3 forbids the plugin words it knows
//! of (`plugins.yaml` vocabulary); S13 forbids the shape, so a word no `plugins.yaml` lists is caught too.
//!
//! A protocol-word expression is recognised by name (syn has no types): its last identifier (field, method or
//! path) is one of [`WORD_NAMES`], or is `protocol` reached through one of [`PROVIDER_BASES`] (`provider.protocol`,
//! `entry.protocol()`); a list of them is one of [`LIST_NAMES`]. A finding is such an expression as an operand of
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

use super::{is_test, item_attrs};

/// Names that hold one provider protocol word wherever they appear.
pub(crate) const WORD_NAMES: [&str; 5] = [
    "dialect",
    "wire_format",
    "provider_protocol",
    "protocol_word",
    "provider_dialect",
];
/// Names that hold a list of provider protocol words.
pub(crate) const LIST_NAMES: [&str; 5] = [
    "dialects",
    "provider_dialects",
    "provider_protocols",
    "protocol_words",
    "wire_formats",
];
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

/// The identifiers of an expression chain, outermost last (`a.b().c` is `a b c`).
fn chain(expr: &Expr, out: &mut Vec<String>) {
    match expr {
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
            // `as_str()`, `as_ref()`, `deref()` and friends keep the value they convert.
            let name = m.method.to_string();
            if !matches!(
                name.as_str(),
                "as_str" | "as_ref" | "as_deref" | "deref" | "to_string" | "to_owned" | "trim"
            ) {
                out.push(name);
            }
        }
        Expr::Paren(p) => chain(&p.expr, out),
        Expr::Reference(r) => chain(&r.expr, out),
        Expr::Unary(u) => chain(&u.expr, out),
        Expr::Group(g) => chain(&g.expr, out),
        _ => {}
    }
}

/// Whether `expr` holds one provider protocol word.
pub(crate) fn is_word(expr: &Expr) -> bool {
    let mut names = Vec::new();
    chain(expr, &mut names);
    let Some(last) = names.last() else {
        return false;
    };
    WORD_NAMES.contains(&last.as_str())
        || (last == "protocol"
            && names[..names.len() - 1]
                .iter()
                .any(|n| PROVIDER_BASES.contains(&n.as_str())))
}

/// Whether `expr` holds a list of provider protocol words.
fn is_list(expr: &Expr) -> bool {
    let mut names = Vec::new();
    chain(expr, &mut names);
    names
        .last()
        .is_some_and(|last| LIST_NAMES.contains(&last.as_str()))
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

struct Scan {
    hits: Vec<(usize, String)>,
}

impl Scan {
    fn hit(&mut self, line: usize, literal: &str, how: &str) {
        self.hits.push((
            line,
            format!("the protocol word is compared to \"{literal}\" in {how}"),
        ));
    }
}

impl<'ast> Visit<'ast> for Scan {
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
                if is_word(word) {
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
            ) && is_word(&node.receiver);
            let on_list = method == "contains" && is_list(&node.receiver);
            if on_word || on_list {
                self.hit(line, &lit, &format!("`{method}`"));
            }
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        if is_word(&node.expr) {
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
                if is_word(&scrutinee) {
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

/// S13 over one parsed core file.
pub(crate) fn protocol_literal_hits(file: &syn::File) -> Vec<(usize, String)> {
    let mut scan = Scan { hits: Vec::new() };
    scan.visit_file(file);
    scan.hits
}

/// `protocol-opaque`: S13 alone over core's tree (every Rust file of the repository but `dist/`, `target/` and
/// test code, as `core-boundary` scans it), so the rule gates on its own while the full boundary scan is still red.
pub(crate) fn protocol_opaque(root: &std::path::Path) -> super::Outcome {
    use super::core_scan::test_file;
    use super::{rel, rust_files, scan_source, sorted_entries};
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
        let Ok(parsed) = syn::parse_file(&text) else {
            continue;
        };
        if is_test(&parsed.attrs) {
            continue;
        }
        for (line, note) in protocol_literal_hits(&parsed) {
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

    fn hits(source: &str) -> Vec<String> {
        let file = syn::parse_file(source).expect("parses");
        protocol_literal_hits(&file)
            .into_iter()
            .map(|(_, note)| note)
            .collect()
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
}
