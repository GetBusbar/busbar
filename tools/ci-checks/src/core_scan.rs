// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The §15.8 core scan (IF §15 rule 8, rounds 8, 27): no first-party plugin name or former name at an
//! identity site in `busbar-migrate`, `plugin-loader`, `busbar-plugin-sdk` (with its `count` and `json`), `busbar-kernel`,
//! `busbar-contract` and every `busbar-core-*` crate. No exemption. The word list is generated from
//! `plugins.yaml` (repo, manifest name, alias, former names) plus the enterprise stamps read from release
//! manifests (`--words <file>`, one word per line); it is never checked into core.
//!
//! An identity site (the whole matching rule, nothing else matches):
//! (i) a string literal, or a `const`/`static` of this file whose value is one, that is an operand of
//!     `==`/`!=`, a `match` or `matches!` arm pattern, or the argument of `eq`/`eq_ignore_ascii_case`/
//!     `starts_with`/`ends_with`/`contains`, where the other side is an identity expression: the field
//!     `identity`, `plugin` or `former_names`, `name` reached through a stamp, spec, caller, admitted or
//!     instance, or a value read from a config `module` key (either side may be wrapped in `Some(..)`);
//! (ii) the value of a `module:` config key (YAML or JSON key position) inside a string literal, not prose that
//!      mentions one, or a struct literal's `identity` field;
//! (iii) the `word` argument of `outbound_owner(styles, word)`.
//!
//! The identity expression is recognised by name (syn has no types), so the accessor names are the list
//! frozen in IF §7.4, §10.3, §11.1, §11.2. A word in a doc comment or an unrelated literal is not a hit.
//! Code inside a macro's body is read as any other ([`visit_macro_code`]); of a body that is no code, the
//! literals alone are read, for (ii).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::parse::{ParseStream, Parser};
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{BinOp, Block, Expr, ExprLit, Item, ItemImpl, Lit, Member, Pat, Token};

use super::{is_test, rel, rust_files, sorted_entries, Outcome};

/// Core's crates under the scan (directory names under `crates/`).
fn scanned(name: &str) -> bool {
    matches!(
        name,
        "busbar"
            | "busbar-host"
            | "busbar-config"
            | "busbar-engine"
            | "busbar-admin"
            | "plugin-loader"
            | "busbar-plugin-sdk"
            | "busbar-contract"
            | "busbar-artifact-verifier"
    )
}

struct Scan<'w> {
    words: &'w BTreeSet<String>,
    consts: Vec<BTreeMap<String, Option<String>>>,
    hits: Vec<(usize, String)>,
}

fn lit_str(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(s), ..
        }) => Some(s.value()),
        Expr::Paren(p) => lit_str(&p.expr),
        Expr::Reference(r) => lit_str(&r.expr),
        Expr::Group(g) => lit_str(&g.expr),
        _ => None,
    }
}

/// The value of a string literal token, plain or raw; None for any other token.
pub(crate) fn str_value(token: &str) -> Option<String> {
    syn::parse_str::<syn::LitStr>(token)
        .ok()
        .map(|literal| literal.value())
}

/// Visits the code in a macro's `tokens`, which syn leaves unparsed: items, else the members of an impl, else
/// expressions between commas, else statements. The spans, so the lines, are the file's own. When the whole is
/// none of these (`select!`), each brace group in it is read the same way, and the answer is false.
pub(crate) fn visit_macro_code<V>(tokens: &TokenStream, visitor: &mut V) -> bool
where
    V: for<'a> Visit<'a>,
{
    if let Ok(file) = syn::parse2::<syn::File>(tokens.clone()) {
        visitor.visit_file(&file);
        return true;
    }
    if let Ok(members) = syn::parse2::<ItemImpl>(quote::quote!(impl X { #tokens })) {
        visitor.visit_item_impl(&members);
        return true;
    }
    let list = Punctuated::<Expr, Token![,]>::parse_terminated;
    if let Ok(list) = list.parse2(tokens.clone()) {
        for expr in &list {
            visitor.visit_expr(expr);
        }
        return true;
    }
    if let Ok(statements) = Block::parse_within.parse2(tokens.clone()) {
        for statement in &statements {
            visitor.visit_stmt(statement);
        }
        return true;
    }
    for tree in tokens.clone() {
        if let TokenTree::Group(group) = tree {
            if group.delimiter() == Delimiter::Brace {
                visit_macro_code(&group.stream(), visitor);
            }
        }
    }
    false
}

/// Whether `path` ends in `Some`, the wrapper a compared `Option` puts around the word.
fn is_some(path: &syn::Path) -> bool {
    path.segments
        .last()
        .is_some_and(|last| last.ident == "Some")
}

fn idents_of(expr: &Expr, out: &mut String) {
    match expr {
        Expr::Path(p) => {
            if let Some(last) = p.path.segments.last() {
                out.push_str(&last.ident.to_string());
                out.push(' ');
            }
        }
        Expr::Field(f) => {
            idents_of(&f.base, out);
            if let Member::Named(id) = &f.member {
                out.push_str(&id.to_string());
                out.push(' ');
            }
        }
        Expr::MethodCall(m) => {
            idents_of(&m.receiver, out);
            out.push_str(&m.method.to_string());
            out.push(' ');
        }
        Expr::Reference(r) => idents_of(&r.expr, out),
        Expr::Paren(p) => idents_of(&p.expr, out),
        Expr::Unary(u) => idents_of(&u.expr, out),
        Expr::Index(i) => idents_of(&i.expr, out),
        Expr::Call(c) => idents_of(&c.func, out),
        _ => {}
    }
}

/// An identity expression, recognised by the accessor names of IF §7.4, §10.3, §11.1, §11.2.
pub(crate) fn is_identity_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Field(f) => match &f.member {
            Member::Named(id) => {
                let name = id.to_string();
                match name.as_str() {
                    "identity" | "plugin" | "former_names" | "module" => true,
                    "name" => {
                        let mut base = String::new();
                        idents_of(&f.base, &mut base);
                        let base = base.to_ascii_lowercase();
                        [
                            "stamp", "spec", "caller", "admitted", "instance", "identity",
                        ]
                        .iter()
                        .any(|word| base.contains(word))
                    }
                    _ => false,
                }
            }
            Member::Unnamed(_) => false,
        },
        Expr::MethodCall(m) => {
            let name = m.method.to_string();
            match name.as_str() {
                "identity" | "plugin" | "former_names" if m.args.is_empty() => true,
                "get" => m
                    .args
                    .first()
                    .and_then(lit_str)
                    .is_some_and(|key| key == "module"),
                "as_str" | "as_ref" | "to_string" | "to_owned" | "trim" | "to_ascii_lowercase"
                | "borrow" | "unwrap" | "as_deref" | "clone" => is_identity_expr(&m.receiver),
                _ => false,
            }
        }
        Expr::Index(i) => lit_str(&i.index).is_some_and(|key| key == "module"),
        Expr::Reference(r) => is_identity_expr(&r.expr),
        Expr::Paren(p) => is_identity_expr(&p.expr),
        Expr::Unary(u) => is_identity_expr(&u.expr),
        Expr::Path(p) => p
            .path
            .get_ident()
            .is_some_and(|id| id == "identity" || id == "module_word"),
        _ => false,
    }
}

/// The values after a `module:` config key in a literal (`module: env`, `"module": "env"`,
/// `module:\n  env`, `- module: env`, `{module: env}`).
///
/// Only a key position counts: `module` (optionally quoted) is the first thing on its line or follows
/// `{`, `[`, `,` or a YAML list `-`. Prose that mentions a config line, such as the 1.5.5
/// remedy text "an `export:` instance with `module: <name>`", has other text before it and is not a key.
pub(crate) fn module_values(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(found) = text[from..].find("module") {
        let at = from + found;
        from = at + "module".len();
        let before = text[..at]
            .trim_end_matches(['"', '\''])
            .trim_end_matches([' ', '\t']);
        let key = match before.chars().last() {
            None | Some('\n' | '\r' | '{' | '[' | ',') => true,
            // A YAML list item: `-` that starts its line or follows whitespace (not `foo-module:`).
            Some('-') => before[..before.len() - 1]
                .chars()
                .last()
                .is_none_or(char::is_whitespace),
            _ => false,
        };
        if !key {
            continue;
        }
        let tail = text[from..].trim_start_matches(['"', '\'']);
        if let Some(after) = tail.strip_prefix(':') {
            let value: String = after
                .trim_start_matches([' ', '\t', '\n', '\r', '"', '\''])
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                .collect();
            if !value.is_empty() {
                out.push(value);
            }
        }
    }
    out
}

impl Scan<'_> {
    /// The value of the string constant `name` in scope here.
    fn constant(&self, name: &syn::Ident) -> Option<String> {
        let name = name.to_string();
        self.consts
            .iter()
            .rev()
            .find_map(|scope| scope.get(&name))
            .cloned()
            .flatten()
    }

    fn resolve(&self, expr: &Expr) -> Option<String> {
        if let Some(value) = lit_str(expr) {
            return Some(value);
        }
        match expr {
            Expr::Path(p) => p.path.get_ident().and_then(|name| self.constant(name)),
            Expr::Reference(r) => self.resolve(&r.expr),
            Expr::Paren(p) => self.resolve(&p.expr),
            Expr::Group(g) => self.resolve(&g.expr),
            Expr::Call(call) if call.args.len() == 1 => match &*call.func {
                Expr::Path(func) if is_some(&func.path) => self.resolve(&call.args[0]),
                _ => None,
            },
            _ => None,
        }
    }

    /// The words a pattern over an identity expression matches: literals and constants, through `|`, `&`,
    /// `Some(..)`, `name @ ..` and parentheses.
    fn pattern(&mut self, pat: &Pat, site: &str) {
        let line = pat.span().start().line;
        match pat {
            Pat::Or(or) => {
                for case in &or.cases {
                    self.pattern(case, site);
                }
            }
            Pat::Paren(p) => self.pattern(&p.pat, site),
            Pat::Reference(r) => self.pattern(&r.pat, site),
            Pat::TupleStruct(tuple) if is_some(&tuple.path) => {
                for elem in &tuple.elems {
                    self.pattern(elem, site);
                }
            }
            Pat::Lit(l) => {
                if let Lit::Str(s) = &l.lit {
                    self.word(Some(s.value()), line, site);
                }
            }
            Pat::Ident(name) => match &name.subpat {
                Some((_, inner)) => self.pattern(inner, site),
                None => {
                    let value = self.constant(&name.ident);
                    self.word(value, line, site);
                }
            },
            Pat::Path(p) => {
                let value = p.path.get_ident().and_then(|name| self.constant(name));
                self.word(value, line, site);
            }
            _ => {}
        }
    }

    fn word(&mut self, value: Option<String>, line: usize, site: &str) {
        if let Some(value) = value {
            if self.words.contains(&value) {
                self.hits.push((
                    line,
                    format!("the plugin word `{value}` at an identity site ({site})"),
                ));
            }
        }
    }
}

fn line_of(expr: &Expr) -> usize {
    expr.span().start().line
}

impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_file(&mut self, file: &'ast syn::File) {
        self.consts.push(local_constants(&file.items));
        visit::visit_file(self, file);
        let _ = self.consts.pop();
    }

    fn visit_item(&mut self, item: &'ast Item) {
        if !is_test(super::item_attrs(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_mod(&mut self, module: &'ast syn::ItemMod) {
        if let Some((_, items)) = &module.content {
            let mut constants = BTreeMap::new();
            if let Some(parent) = self.consts.first() {
                for item in items {
                    if let Item::Use(import) = item {
                        if !is_test(&import.attrs) {
                            if let syn::UseTree::Path(path) = &import.tree {
                                if path.ident == "super" {
                                    import_constants(&path.tree, parent, &mut constants);
                                }
                            }
                        }
                    }
                }
            }
            constants.extend(local_constants(items));
            let outer = std::mem::replace(&mut self.consts, vec![constants]);
            visit::visit_item_mod(self, module);
            self.consts = outer;
        }
    }

    fn visit_block(&mut self, block: &'ast syn::Block) {
        let items = block.stmts.iter().filter_map(|stmt| match stmt {
            syn::Stmt::Item(item) => Some(item),
            _ => None,
        });
        self.consts.push(local_constants(items));
        visit::visit_block(self, block);
        let _ = self.consts.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if !is_test(&node.attrs) {
            visit::visit_impl_item_fn(self, node);
        }
    }

    fn visit_expr_binary(&mut self, node: &'ast syn::ExprBinary) {
        if matches!(node.op, BinOp::Eq(_) | BinOp::Ne(_)) {
            let line = line_of(&node.left);
            if is_identity_expr(&node.left) {
                let value = self.resolve(&node.right);
                self.word(value, line, "==");
            }
            if is_identity_expr(&node.right) {
                let value = self.resolve(&node.left);
                self.word(value, line, "==");
            }
        }
        visit::visit_expr_binary(self, node);
    }

    fn visit_expr_match(&mut self, node: &'ast syn::ExprMatch) {
        if is_identity_expr(&node.expr) {
            for arm in &node.arms {
                self.pattern(&arm.pat, "match arm");
            }
        }
        visit::visit_expr_match(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        let name = node.method.to_string();
        if matches!(
            name.as_str(),
            "eq" | "eq_ignore_ascii_case" | "starts_with" | "ends_with" | "contains"
        ) && is_identity_expr(&node.receiver)
        {
            if let Some(arg) = node.args.first() {
                let value = self.resolve(arg);
                self.word(value, line_of(arg), &name);
            }
        }
        if name == "outbound_owner" {
            if let Some(arg) = node.args.iter().nth(1) {
                let value = self.resolve(arg);
                self.word(value, line_of(arg), "outbound_owner");
            }
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(p) = &*node.func {
            if p.path
                .segments
                .last()
                .is_some_and(|s| s.ident == "outbound_owner")
            {
                if let Some(arg) = node.args.iter().nth(1) {
                    let value = self.resolve(arg);
                    self.word(value, line_of(arg), "outbound_owner");
                }
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_struct(&mut self, node: &'ast syn::ExprStruct) {
        for field in &node.fields {
            if matches!(&field.member, Member::Named(id) if id == "identity") {
                let value = self.resolve(&field.expr);
                self.word(value, line_of(&field.expr), "struct literal `identity`");
            }
        }
        visit::visit_expr_struct(self, node);
    }

    fn visit_attribute(&mut self, node: &'ast syn::Attribute) {
        if !node.path().is_ident("doc") {
            visit::visit_attribute(self, node);
        }
    }

    fn visit_lit_str(&mut self, node: &'ast syn::LitStr) {
        for value in module_values(&node.value()) {
            self.word(Some(value), node.span().start().line, "`module:` value");
        }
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
                let guard = if input.peek(Token![if]) {
                    input.parse::<Token![if]>()?;
                    Some(input.parse::<Expr>()?)
                } else {
                    None
                };
                input.parse::<Option<Token![,]>>()?;
                Ok((scrutinee, pat, guard))
            });
            if let Ok((scrutinee, pat, guard)) = parsed {
                if is_identity_expr(&scrutinee) {
                    self.pattern(&pat, "matches!");
                }
                self.visit_expr(&scrutinee);
                if let Some(guard) = &guard {
                    self.visit_expr(guard);
                }
            }
        } else if !visit_macro_code(&node.tokens, self) {
            let mut tokens = Vec::new();
            super::plugin_rules::flatten(node.tokens.clone(), &mut tokens);
            for token in tokens {
                for value in module_values(&str_value(&token.text).unwrap_or_default()) {
                    self.word(Some(value), token.line, "`module:` value");
                }
            }
        }
        visit::visit_macro(self, node);
    }
}

/// Bring unqualified constants explicitly imported from the parent module into this scope.
fn import_constants(
    tree: &syn::UseTree,
    parent: &BTreeMap<String, Option<String>>,
    local: &mut BTreeMap<String, Option<String>>,
) {
    let (source, binding) = match tree {
        syn::UseTree::Glob(_) => {
            local.extend(parent.clone());
            return;
        }
        syn::UseTree::Group(group) => {
            for item in &group.items {
                import_constants(item, parent, local);
            }
            return;
        }
        syn::UseTree::Name(name) => (&name.ident, &name.ident),
        syn::UseTree::Rename(name) => (&name.ident, &name.rename),
        syn::UseTree::Path(_) => return,
    };
    if let Some(value) = parent.get(&source.to_string()) {
        local.insert(binding.to_string(), value.clone());
    }
}

/// Local item declarations are in scope throughout their owning module or block.
fn local_constants<'a>(
    items: impl IntoIterator<Item = &'a Item>,
) -> BTreeMap<String, Option<String>> {
    items
        .into_iter()
        .filter(|item| !is_test(super::item_attrs(item)))
        .filter_map(|item| {
            let (name, expr) = match item {
                Item::Const(node) => (&node.ident, &node.expr),
                Item::Static(node) => (&node.ident, &node.expr),
                _ => return None,
            };
            Some((name.to_string(), lit_str(expr)))
        })
        .collect()
}

/// The identity-site hits of one source file: (line, note).
pub(crate) fn identity_hits(
    source: &str,
    words: &BTreeSet<String>,
) -> Result<Vec<(usize, String)>, String> {
    let file = syn::parse_file(source).map_err(|error| format!("syn: {error}"))?;
    if is_test(&file.attrs) {
        return Ok(Vec::new());
    }
    let mut scan = Scan {
        words,
        consts: Vec::new(),
        hits: Vec::new(),
    };
    scan.visit_file(&file);
    scan.hits.sort();
    scan.hits.dedup();
    Ok(scan.hits)
}

/// `core-scan [--words <file>]`: the words come from plugins.yaml and the optional enterprise list.
pub(crate) fn core_scan(root: &Path, args: &[String]) -> Outcome {
    let yaml = std::fs::read_to_string(root.join("plugins.yaml"))
        .map_err(|error| format!("plugins.yaml: {error}"))?;
    // The job passes `"$ENTERPRISE_STAMP_WORDS"`, empty where no release manifests exist.
    let extra = super::boundary::extra_words(args)?;
    let words = super::fleet::plugin_words(&yaml, &extra);
    let mut findings = Vec::new();
    for dir in sorted_entries(&root.join("crates"))? {
        let name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if !dir.is_dir() || !scanned(name) {
            continue;
        }
        let mut files = Vec::new();
        rust_files(&dir, &mut files)?;
        for file in files {
            if test_file(Path::new(&rel(root, &file))) {
                continue;
            }
            let text = std::fs::read_to_string(&file)
                .map_err(|error| format!("{}: {error}", rel(root, &file)))?;
            match identity_hits(&text, &words) {
                Ok(hits) => {
                    for (line, note) in hits {
                        findings.push(format!("{}:{line}: {note} (§15 rule 8)", rel(root, &file)));
                    }
                }
                Err(error) => findings.push(format!("{}: {error}", rel(root, &file))),
            }
        }
    }
    Ok(findings)
}

/// A file that is test code by name: `tests.rs`, `*_tests.rs`, `test_*.rs` (`test_host.rs`,
/// `test_support`) or anything under a `tests`/`test_support` directory.
pub(crate) fn test_file(file: &Path) -> bool {
    let stem = file.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    stem == "tests"
        || stem.ends_with("_tests")
        || stem.starts_with("test_")
        || file
            .components()
            .any(|part| matches!(part.as_os_str().to_str(), Some("tests" | "test_support")))
}
