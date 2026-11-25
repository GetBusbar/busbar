// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUGIN-FAULT-POLICY v3 (designer 2A point 9): a slot's state word and its instance's breaker cell
//! are ONE. Only the loader's slot table opens a serving slot, under its lock, with the cell
//! (`SlotTable::hung`, the FAULT path). The host side's slot cell offers no production way to move
//! a serving slot (LIVE or FAULTED) to OPEN on its own: such a move opens the instance without its
//! breaker, so nothing ever tends it (no cooldown, no probe, no row) and it stays refused for good.
//! A direct move is a test's tool only (`cfg(test)`, `conformance` or `test-support`, features
//! that never ship).
//!
//! Rejected in busbar-plugin-abi `host_side/driver.rs` wherever it is compiled into a production
//! build: (a) a fn named `quarantine`; (b) a `shift(_, <LIVE|FAULTED>, OPEN)` call in any fn.

use std::path::Path;

use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Attribute, Meta, Token};

/// `Some(false)`: the predicate is false in a production build.
fn cfg_value(meta: &Meta) -> Option<bool> {
    match meta {
        Meta::Path(p) if p.is_ident("test") => Some(false),
        Meta::NameValue(n) if n.path.is_ident("feature") => match &n.value {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) if matches!(s.value().as_str(), "test-support" | "conformance") => Some(false),
            _ => None,
        },
        Meta::List(l) => {
            let nested = Punctuated::<Meta, Token![,]>::parse_terminated
                .parse2(l.tokens.clone())
                .ok()?;
            let values: Vec<_> = nested.iter().map(cfg_value).collect();
            if l.path.is_ident("all") {
                values.contains(&Some(false)).then_some(false)
            } else if l.path.is_ident("any") {
                values.iter().all(|v| *v == Some(false)).then_some(false)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The item is compiled into a production build.
fn shipping(attrs: &[Attribute]) -> bool {
    !attrs
        .iter()
        .filter(|a| a.path().is_ident("cfg"))
        .any(|a| a.parse_args::<Meta>().ok().as_ref().and_then(cfg_value) == Some(false))
}

/// The last segment of a path expression (`Self::OPEN`, `SlotCell::LIVE`), if the argument is one.
fn last_word(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

/// Every opening move in a fn body: a `shift(_, LIVE|FAULTED, OPEN)` call or a `quarantine(..)` call.
struct Moves(Vec<String>);

impl<'ast> Visit<'ast> for Moves {
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let args: Vec<_> = call.args.iter().collect();
        if call.method == "shift" && args.len() == 3 {
            let from = last_word(args[1]);
            let to = last_word(args[2]);
            if matches!(from.as_deref(), Some("LIVE" | "FAULTED")) && to.as_deref() == Some("OPEN")
            {
                self.0
                    .push(format!("shift(_, {}, OPEN)", from.unwrap_or_default()));
            }
        }
        if call.method == "quarantine" {
            self.0.push("quarantine(..)".to_owned());
        }
        visit::visit_expr_method_call(self, call);
    }
}

struct Scan {
    /// The enclosing impl ships.
    open: bool,
    owner: String,
    found: Vec<String>,
}

impl Scan {
    fn judge(&mut self, attrs: &[Attribute], sig: &syn::Signature, body: &syn::Block) {
        if !(self.open && shipping(attrs)) {
            return;
        }
        if sig.ident == "quarantine" {
            self.found.push(format!(
                "`{}::{}` ships: a production move to OPEN without the breaker",
                self.owner, sig.ident
            ));
        }
        let mut moves = Moves(Vec::new());
        moves.visit_block(body);
        for one in moves.0 {
            self.found.push(format!(
                "`{}::{}` ships and calls `{one}`: it opens a serving slot without the breaker",
                self.owner, sig.ident
            ));
        }
    }
}

impl<'ast> Visit<'ast> for Scan {
    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        let was = (self.open, std::mem::take(&mut self.owner));
        self.open = was.0 && shipping(&i.attrs);
        self.owner = match &*i.self_ty {
            syn::Type::Path(p) => p
                .path
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default(),
            _ => String::new(),
        };
        visit::visit_item_impl(self, i);
        self.open = was.0;
        self.owner = was.1;
    }

    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        let was = self.open;
        self.open = was && shipping(&m.attrs);
        visit::visit_item_mod(self, m);
        self.open = was;
    }

    fn visit_impl_item_fn(&mut self, f: &'ast syn::ImplItemFn) {
        self.judge(&f.attrs, &f.sig, &f.block);
    }

    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        self.judge(&f.attrs, &f.sig, &f.block);
    }
}

#[test]
fn no_production_path_opens_a_slot_without_its_breaker() {
    let file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../busbar-plugin-abi/src/host_side/driver.rs");
    let text = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{file:?}: {e}"));
    let parsed = syn::parse_file(&text).unwrap_or_else(|e| panic!("{file:?}: {e}"));
    let mut scan = Scan {
        open: true,
        owner: String::new(),
        found: Vec::new(),
    };
    scan.visit_file(&parsed);
    assert!(
        scan.found.is_empty(),
        "PLUGIN-FAULT-POLICY v3 point 9: the host side opens a serving slot without the instance's \
         breaker cell (never tended: no cooldown, no probe, no row); delete the move or gate it to \
         tests (`cfg(any(test, feature = \"conformance\"))`):\n{}",
        scan.found.join("\n")
    );
}
