// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PERF-ANSWER-ONE-WALK, binding condition 5: an OK answer whose records the envelope has not walked
//! (`Answer::deferred`) is a distinct type, `Unwalked`, so no caller can read its records without the walk.
//!
//! Read from the abi's own source (`host_side/answer.rs`):
//! (a) `Answer::deferred` and `Answer::deferred_opener` answer a `DeferredAnswer`, never an `Answer`;
//! (b) `Unwalked` exists and has no public field;
//! (c) no method of `Unwalked` returns anything that names `Records`, `Rec` or `Answer` (its records are reached
//!     only inside the closure its walk hands them to), and its walk consumes it (`self` by value: one walk);
//! (d) nothing converts an `Unwalked` into an `Answer` (`From`/`Into` impls).

use syn::visit::{self, Visit};

const ANSWER_RS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../busbar-plugin-abi/src/host_side/answer.rs"
);

fn names(ty: &syn::ReturnType, words: &[&str]) -> Option<String> {
    struct Find<'w>(&'w [&'w str], Option<String>);
    impl<'ast> Visit<'ast> for Find<'_> {
        fn visit_path_segment(&mut self, s: &'ast syn::PathSegment) {
            if self.0.iter().any(|w| s.ident == *w) {
                self.1.get_or_insert(s.ident.to_string());
            }
            visit::visit_path_segment(self, s);
        }
    }
    let mut find = Find(words, None);
    find.visit_return_type(ty);
    find.1
}

fn self_type(i: &syn::ItemImpl) -> Option<String> {
    match &*i.self_ty {
        syn::Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        _ => None,
    }
}

#[test]
fn a_deferred_answer_is_a_distinct_type_whose_records_only_its_walk_reaches() {
    let text = std::fs::read_to_string(ANSWER_RS).expect("the abi's answer.rs");
    let file = syn::parse_file(&text).expect("answer.rs parses");
    let mut found = Vec::new();
    let mut unwalked = false;
    let mut walks = false;
    for item in &file.items {
        match item {
            syn::Item::Struct(s) if s.ident == "Unwalked" => {
                unwalked = true;
                for field in &s.fields {
                    if matches!(field.vis, syn::Visibility::Public(_)) {
                        found.push(format!("Unwalked has a public field {:?}", field.ident));
                    }
                }
            }
            syn::Item::Impl(i) => {
                let of = self_type(i);
                if let Some((_, path, _)) = &i.trait_ {
                    let tr = path
                        .segments
                        .last()
                        .map(|s| s.ident.to_string())
                        .unwrap_or_default();
                    let generic = quote_free(path);
                    if (tr == "From"
                        && of.as_deref() == Some("Answer")
                        && generic.contains("Unwalked"))
                        || (tr == "Into" && of.as_deref() == Some("Unwalked"))
                    {
                        found.push(format!(
                            "an `impl {tr}` converts an Unwalked into an Answer"
                        ));
                    }
                    continue;
                }
                for f in i.items.iter().filter_map(|it| match it {
                    syn::ImplItem::Fn(f) => Some(f),
                    _ => None,
                }) {
                    let sig = &f.sig;
                    match of.as_deref() {
                        Some("Answer")
                            if sig.ident == "deferred" || sig.ident == "deferred_opener" =>
                        {
                            if names(&sig.output, &["DeferredAnswer"]).is_none() {
                                found.push(format!(
                                    "Answer::{} answers no DeferredAnswer",
                                    sig.ident
                                ));
                            }
                        }
                        Some("Unwalked") => {
                            if let Some(name) = names(&sig.output, &["Records", "Rec", "Answer"]) {
                                found.push(format!("Unwalked::{} returns `{name}`", sig.ident));
                            }
                            if sig.ident == "walk" {
                                walks = true;
                                let by_value = sig.inputs.first().is_some_and(|arg| {
                                    matches!(arg, syn::FnArg::Receiver(r) if r.reference.is_none())
                                });
                                if !by_value {
                                    found.push("Unwalked::walk does not consume the answer".into());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    if !unwalked {
        found.push(
            "no `Unwalked` type: a deferred answer is still an `Answer` with `records()`".into(),
        );
    }
    if !walks {
        found.push("no `Unwalked::walk`".into());
    }
    assert!(found.is_empty(), "{found:#?}");
}

/// The path's generic arguments, as text (enough to see which type a `From<..>` names).
fn quote_free(path: &syn::Path) -> String {
    let mut out = String::new();
    for seg in &path.segments {
        if let syn::PathArguments::AngleBracketed(args) = &seg.arguments {
            for arg in &args.args {
                if let syn::GenericArgument::Type(syn::Type::Path(p)) = arg {
                    for s in &p.path.segments {
                        out.push_str(&s.ident.to_string());
                        out.push(' ');
                    }
                }
            }
        }
    }
    out
}
