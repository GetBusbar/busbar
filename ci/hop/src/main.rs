// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `ci/hop`: no thread hop around a plugin entry (ABI-MIN3-INTERFACE §15 rule 10, §0 I10, §10.7; owner W1-H0).
//!
//! `entry::guard` is the only entry path and is always called inline, on the thread that runs the plugin. A
//! syn scan of the MIN-3 entry machinery (`busbar-plugin-sdk[host]` and busbar-host's loader files) refuses:
//! - a call of `on_plugin_thread` or `on_worker` anywhere but image/stage.rs's `STAGE_HOPS` (the dlopen and
//!   dlclose of a staged image): none is a plugin entry;
//! - a raw vtable call (a call through a fn-pointer field, `(vt.f)(..)`, also through `?`, `unwrap` or `expect`)
//!   outside a closure passed to `guard`. A pointer bound to a local first (`if let Some(f) = vt.f`) reads as an
//!   ordinary call without types and is not seen;
//! - a `guard` call inside a closure passed to `spawn_blocking`, a worker hop or `std::thread::spawn`.
//!
//! A macro body that parses as items (`impl_one! { fn f() {..} }`) is read as those items. Any other macro body
//! (`tokio::select!`) is searched by name for the refused hand-off calls only.
//!
//! Test code is skipped: `#[cfg(test)]` items and modules, `#[test]` fns, and `tests` directories.
//!
//! The data path (`DATA_PATH`: the engine's request-path files) is scanned for the other way a request leaves its
//! thread: core wrapping a plugin crossing, or what a session waits on, in a hand-off. There a call of
//! `spawn_blocking`, `block_in_place`, `block_on`, `blocking_send` or `blocking_recv` is refused unless its
//! (file, fn) is in `DATA_ALLOW`, each entry with the reason it is not on a request's path. A request is a task on
//! one core from accept to its last byte; a plane session awaits its seams and calls the plugin inline.
//!
//! Usage: `busbar-ci-hop` from anywhere in the checkout. Each finding prints as one line and fails the run.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use proc_macro2::{Delimiter, Ident, TokenStream, TokenTree};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ExprCall, ExprMethodCall, ImplItemFn, ItemFn, ItemImpl, ItemMacro};
use syn::{ItemMod, Macro, Meta};

/// The MIN-3 entry machinery, relative to the repository root.
const SCOPE: [&str; 5] = [
    "crates/busbar-plugin-sdk/src/host_side",
    "crates/busbar-host/src/image.rs",
    "crates/busbar-host/src/image/stage.rs",
    "crates/busbar-host/src/instance.rs",
    "crates/busbar-host/src/store.rs",
];
const STAGE: &str = "crates/busbar-host/src/image/stage.rs";
/// stage.rs's fns that dlopen or dlclose on the worker (§11.1): no plugin code runs there beyond the image's
/// constructors.
const STAGE_HOPS: [&str; 3] = ["try_open_memfd", "open_staged_file", "open_and_admit"];
/// The calls that run a closure on the permanent FFI worker.
const WORKER_HOPS: [&str; 2] = ["on_plugin_thread", "on_worker"];

/// Where a request runs: the rc3 engine hot-path files (excluding boot-only fetch/load paths). `authn.rs` and
/// `snapshot.rs` are not here: they hold reasoned hand-offs that would each need a `DATA_ALLOW` entry.
const DATA_PATH: [&str; 10] = [
    "crates/busbar-engine/src/byok.rs",
    "crates/busbar-engine/src/channel.rs",
    "crates/busbar-engine/src/connections.rs",
    "crates/busbar-engine/src/envelope.rs",
    "crates/busbar-engine/src/exchange.rs",
    "crates/busbar-engine/src/grants.rs",
    "crates/busbar-engine/src/hooks.rs",
    "crates/busbar-engine/src/pipeline.rs",
    "crates/busbar-engine/src/rendezvous.rs",
    "crates/busbar-engine/src/standing.rs",
];

/// The calls that hand work to another thread or block a thread on a runtime.
const BLOCKING: [&str; 5] = [
    "spawn_blocking",
    "block_in_place",
    "block_on",
    "blocking_send",
    "blocking_recv",
];

/// (file, fn, why) of every data-path hand-off that is not on a request's path. Nothing else may hand off, and
/// no scanned file holds one today.
const DATA_ALLOW: [(&str, &str, &str); 0] = [];

fn main() -> ExitCode {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    match scan_tree(&root) {
        Ok(findings) if findings.is_empty() => {
            println!("hop: clean");
            ExitCode::SUCCESS
        }
        Ok(findings) => {
            for finding in &findings {
                println!("hop: {finding}");
            }
            ExitCode::FAILURE
        }
        Err(error) => {
            println!("hop: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Every finding in the checkout at `root`.
fn scan_tree(root: &Path) -> Result<Vec<String>, String> {
    let mut files = Vec::new();
    for scope in SCOPE {
        collect(&root.join(scope), &mut files)?;
    }
    files.sort();
    let mut findings = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(root)
            .map_err(|_| format!("{} is outside the checkout", file.display()))?;
        let rel = rel.to_string_lossy().replace('\\', "/");
        let text = std::fs::read_to_string(&file).map_err(|e| format!("{rel}: {e}"))?;
        findings.extend(scan_source(&rel, &text));
    }
    let mut data = Vec::new();
    for scope in DATA_PATH {
        collect(&root.join(scope), &mut data)?;
    }
    data.sort();
    for file in data {
        let rel = file
            .strip_prefix(root)
            .map_err(|_| format!("{} is outside the checkout", file.display()))?;
        let rel = rel.to_string_lossy().replace('\\', "/");
        let text = std::fs::read_to_string(&file).map_err(|e| format!("{rel}: {e}"))?;
        findings.extend(scan_data_source(&rel, &text));
    }
    Ok(findings)
}

/// The data-path findings in one source file: every blocking hand-off not in `DATA_ALLOW`.
fn scan_data_source(rel: &str, text: &str) -> Vec<String> {
    let file = match syn::parse_file(text) {
        Ok(file) => file,
        Err(error) => return vec![format!("{rel}: cannot parse: {error}")],
    };
    let mut scan = DataScan {
        rel,
        function: String::new(),
        findings: Vec::new(),
    };
    scan.visit_file(&file);
    scan.findings
}

struct DataScan<'a> {
    rel: &'a str,
    /// The fn being read (empty at item level).
    function: String,
    findings: Vec<String>,
}

impl DataScan<'_> {
    fn check(&mut self, name: &str, at: &impl Spanned) {
        if !BLOCKING.contains(&name) {
            return;
        }
        let allowed = DATA_ALLOW
            .iter()
            .any(|(file, function, _)| *file == self.rel && *function == self.function);
        if !allowed {
            let line = at.span().start().line;
            self.findings.push(format!(
                "{}:{line}: `{name}` on the data path: a request is one task on one core (await it, call the plugin inline)",
                self.rel
            ));
        }
    }
}

impl<'ast> Visit<'ast> for DataScan<'_> {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if !is_test(&node.attrs) {
            visit::visit_item_mod(self, node);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if is_test(&node.attrs) {
            return;
        }
        let outer = std::mem::replace(&mut self.function, node.sig.ident.to_string());
        visit::visit_item_fn(self, node);
        self.function = outer;
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if !is_test(&node.attrs) {
            visit::visit_item_impl(self, node);
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if is_test(&node.attrs) {
            return;
        }
        let outer = std::mem::replace(&mut self.function, node.sig.ident.to_string());
        visit::visit_impl_item_fn(self, node);
        self.function = outer;
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        if let Some((name, _)) = callee(&node.func) {
            self.check(&name, node);
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        self.check(&node.method.to_string(), node);
        visit::visit_expr_method_call(self, node);
    }

    fn visit_item_macro(&mut self, node: &'ast ItemMacro) {
        if !is_test(&node.attrs) {
            visit::visit_item_macro(self, node);
        }
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        match syn::parse2::<syn::File>(node.tokens.clone()) {
            Ok(items) => self.visit_file(&items),
            Err(_) => {
                for call in token_calls(node.tokens.clone()) {
                    self.check(&call.to_string(), &call);
                }
            }
        }
    }
}

/// The name of every `name(..)` in a macro body that is not a list of items, at any depth.
fn token_calls(tokens: TokenStream) -> Vec<Ident> {
    let mut calls = Vec::new();
    let mut before = None;
    for token in tokens {
        if let TokenTree::Group(group) = &token {
            if let (Some(TokenTree::Ident(name)), Delimiter::Parenthesis) =
                (before, group.delimiter())
            {
                calls.push(name);
            }
            calls.extend(token_calls(group.stream()));
        }
        before = Some(token);
    }
    calls
}

/// The `.rs` files under `path` (a file or a directory), `tests` directories and `*_tests.rs` files left out.
fn collect(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if path.is_file() {
        out.push(path.to_path_buf());
        return Ok(());
    }
    let entries = std::fs::read_dir(path).map_err(|e| format!("{}: {e}", path.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if path.is_dir() {
            if name != "tests" {
                collect(&path, out)?;
            }
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// The findings in one source file, `rel` being its path from the repository root.
fn scan_source(rel: &str, text: &str) -> Vec<String> {
    let file = match syn::parse_file(text) {
        Ok(file) => file,
        Err(error) => return vec![format!("{rel}: cannot parse: {error}")],
    };
    let mut scan = Scan {
        rel,
        function: String::new(),
        hop: 0,
        guarded: 0,
        findings: Vec::new(),
    };
    scan.visit_file(&file);
    scan.findings
}

struct Scan<'a> {
    rel: &'a str,
    /// The fn being read (empty at item level).
    function: String,
    /// Closures passed to a thread hop that enclose the expression being read.
    hop: usize,
    /// Closures passed to `guard`, on the thread being read, that enclose the expression being read.
    guarded: usize,
    findings: Vec<String>,
}

impl Scan<'_> {
    fn finding(&mut self, at: &impl Spanned, why: &str) {
        let line = at.span().start().line;
        self.findings.push(format!("{}:{line}: {why}", self.rel));
    }

    /// Reads a hop's arguments as hop closures: a guard around the hop does not cover the other thread.
    fn hop_args<'e>(&mut self, args: impl IntoIterator<Item = &'e Expr>) {
        let guarded = std::mem::take(&mut self.guarded);
        self.hop += 1;
        for arg in args {
            self.visit_expr(arg);
        }
        self.hop -= 1;
        self.guarded = guarded;
    }

    /// Refuses a call of a `WORKER_HOPS` fn outside stage.rs's `STAGE_HOPS`.
    fn check_worker_hop(&mut self, at: &impl Spanned) {
        if self.rel != STAGE || !STAGE_HOPS.contains(&self.function.as_str()) {
            self.finding(
                at,
                "on_plugin_thread or on_worker outside stage.rs's dlopen and dlclose (§15 rule 10)",
            );
        }
    }
}

/// The last segment of a call's callee path (`entry::guard` -> `guard`), and whether the path names `thread`.
fn callee(func: &Expr) -> Option<(String, bool)> {
    let Expr::Path(path) = func else {
        return None;
    };
    let segments = &path.path.segments;
    let last = segments.last()?.ident.to_string();
    let thread = segments.iter().any(|s| s.ident == "thread");
    Some((last, thread))
}

/// A call through a fn-pointer field: `(x.f)(..)`, or `(x.f?)(..)`, `(x.f.unwrap())(..)` and
/// `(x.f.expect(..))(..)` for an optional one.
fn raw_field_call(mut func: &Expr) -> bool {
    loop {
        func = match func {
            Expr::Paren(inner) => &inner.expr,
            Expr::Try(inner) => &inner.expr,
            Expr::MethodCall(call) if call.method == "unwrap" || call.method == "expect" => {
                &call.receiver
            }
            other => return matches!(other, Expr::Field(_)),
        };
    }
}

/// `#[test]`, `#[cfg(test)]` or `#[cfg(all(test, ..))]`.
fn is_test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if attr.path().is_ident("test") {
            return true;
        }
        if !attr.path().is_ident("cfg") {
            return false;
        }
        match attr.parse_args::<Meta>() {
            Ok(Meta::Path(path)) => path.is_ident("test"),
            Ok(Meta::List(list)) if list.path.is_ident("all") => list
                .tokens
                .clone()
                .into_iter()
                .next()
                .is_some_and(|first| first.to_string() == "test"),
            _ => false,
        }
    })
}

impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if !is_test(&node.attrs) {
            visit::visit_item_mod(self, node);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if is_test(&node.attrs) {
            return;
        }
        let outer = std::mem::replace(&mut self.function, node.sig.ident.to_string());
        visit::visit_item_fn(self, node);
        self.function = outer;
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if !is_test(&node.attrs) {
            visit::visit_item_impl(self, node);
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if is_test(&node.attrs) {
            return;
        }
        let outer = std::mem::replace(&mut self.function, node.sig.ident.to_string());
        visit::visit_impl_item_fn(self, node);
        self.function = outer;
    }

    fn visit_expr_call(&mut self, node: &'ast ExprCall) {
        match callee(&node.func) {
            Some((name, _)) if WORKER_HOPS.contains(&name.as_str()) => {
                self.check_worker_hop(node);
                self.hop_args(&node.args);
            }
            Some((name, _)) if name == "spawn_blocking" => self.hop_args(&node.args),
            Some((name, true)) if name == "spawn" => self.hop_args(&node.args),
            Some((name, _)) if name == "guard" => {
                if self.hop > 0 {
                    self.finding(
                        node,
                        "entry::guard inside a closure passed to a thread hop; call it inline (I10)",
                    );
                }
                for arg in &node.args {
                    // Only the closure runs under the guard; the other arguments are evaluated before it.
                    let closure = usize::from(matches!(arg, Expr::Closure(_)));
                    self.guarded += closure;
                    self.visit_expr(arg);
                    self.guarded -= closure;
                }
            }
            _ => {
                if raw_field_call(&node.func) && self.guarded == 0 {
                    self.finding(
                        node,
                        "a raw vtable call outside a closure passed to entry::guard (I10)",
                    );
                }
                visit::visit_expr_call(self, node);
            }
        }
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if node.method == "spawn_blocking" {
            self.visit_expr(&node.receiver);
            self.hop_args(&node.args);
        } else {
            visit::visit_expr_method_call(self, node);
        }
    }

    fn visit_item_macro(&mut self, node: &'ast ItemMacro) {
        if !is_test(&node.attrs) {
            visit::visit_item_macro(self, node);
        }
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        match syn::parse2::<syn::File>(node.tokens.clone()) {
            Ok(items) => self.visit_file(&items),
            Err(_) => {
                for call in token_calls(node.tokens.clone()) {
                    if WORKER_HOPS.contains(&call.to_string().as_str()) {
                        self.check_worker_hop(&call);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "crates/busbar-plugin-sdk/src/host_side/driver.rs";

    #[test]
    fn a_worker_hop_is_allowed_only_at_the_named_sites() {
        let named = "fn try_open_memfd() { on_worker(|| ()); }
                     fn open_staged_file() { crate::ffi_thread::on_plugin_thread(|| ()); }
                     fn open_and_admit() { let abort = |o: O| { on_worker(move || o.close()) }; }";
        assert!(scan_source(STAGE, named).is_empty());
        for other in [
            "fn sweep() { crate::ffi_thread::on_plugin_thread(|| ()); }",
            "fn sweep() { on_worker(|| ()); }",
        ] {
            let found = scan_source(STAGE, other);
            assert_eq!(found.len(), 1, "{other}: {found:?}");
            assert!(found[0].starts_with(&format!("{STAGE}:1:")), "{found:?}");
            assert_eq!(scan_source(HOST, other).len(), 1, "{other}");
        }
        assert_eq!(scan_source(HOST, named).len(), 3);
    }

    #[test]
    fn a_guard_inside_a_hop_is_refused() {
        for hop in [
            "fn f() { tokio::task::spawn_blocking(move || entry::guard(o, 1, None, |out| 0)); }",
            "fn f() { handle.spawn_blocking(move || guard(o, 1, None, |out| 0)); }",
            "fn f() { std::thread::spawn(move || { guard(o, 1, None, |out| 0) }); }",
            "fn open_staged_file() { on_worker(|| guard(o, 1, None, |out| 0)); }",
            "impl StoreLane { fn run(&self) { spawn_blocking(move || guard(o, 1, None, |out| 0)); } }",
        ] {
            let found = scan_source(STAGE, hop);
            assert_eq!(found.len(), 1, "{hop}: {found:?}");
            assert!(found[0].contains("thread hop"), "{found:?}");
        }
        assert!(
            scan_source(
                HOST,
                "fn f() { pool.spawn(|| guard(o, 1, None, |out| 0)); }"
            )
            .is_empty()
        );
    }

    #[test]
    fn a_raw_vtable_call_runs_only_inside_guard() {
        let bare = "fn resume(vt: &Vt) -> u32 { (vt.resume)(core::ptr::null_mut(), 7) }";
        let found = scan_source(HOST, bare);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with(&format!("{HOST}:1: a raw vtable call")),
            "{found:?}"
        );
        let inline = "fn resume(vt: &Vt) -> u32 { entry::guard(owner, 58, None, |out| (vt.resume)(out, 7)) }";
        assert!(scan_source(HOST, inline).is_empty());
        assert!(scan_source(HOST, "fn f(x: &X) -> u32 { x.method(1) + f(2) }").is_empty());
    }

    #[test]
    fn test_code_is_skipped() {
        let tests = "#[cfg(test)] mod tests { fn f() { (vt.resume)(1); on_plugin_thread(|| ()); } }
                     #[test] fn t() { (vt.close)(1); }
                     #[cfg(all(test, unix))] fn u() { (vt.close)(1); }";
        assert!(scan_source(HOST, tests).is_empty());
        assert_eq!(
            scan_source(HOST, "#[cfg(unix)] fn u() { (vt.close)(1); }").len(),
            1
        );
    }

    #[test]
    fn an_unparsable_file_is_a_finding() {
        assert_eq!(scan_source(HOST, "fn (").len(), 1);
    }

    #[test]
    fn a_data_path_hand_off_is_refused_outside_the_allow_list() {
        const PORT: &str = "crates/busbar-engine/src/pipeline.rs";
        for hop in [
            "async fn serve() { tokio::task::spawn_blocking(move || 1).await; }",
            "fn walk(h: &Handle) { h.block_on(far.next()); }",
            "fn items(s: &S) { s.body.blocking_send(1); }",
            "fn f() { tokio::task::block_in_place(|| 1); }",
            "fn f(r: &mut R) { r.blocking_recv(); }",
        ] {
            let found = scan_data_source(PORT, hop);
            assert_eq!(found.len(), 1, "{hop}: {found:?}");
            assert!(found[0].contains("on the data path"), "{found:?}");
        }
        assert!(scan_data_source(PORT, "async fn f() { far.next().await; }").is_empty());
        for tests in [
            "#[cfg(test)] mod tests { fn f() { spawn_blocking(|| 1); } }",
            "#[cfg(test)] mod tests { impl_one! { fn f() { spawn_blocking(|| 1); } } }",
            "#[cfg(test)] impl_one! { fn f() { spawn_blocking(|| 1); } }",
            "impl_one! { #[cfg(test)] fn f() { spawn_blocking(|| 1); } }",
        ] {
            assert!(scan_data_source(PORT, tests).is_empty(), "{tests}");
        }
    }

    #[test]
    fn fix1_calls_inside_macro_bodies_are_scanned() {
        const DATA: &str = "crates/busbar-engine/src/pipeline.rs";
        for hop in [
            "impl_one! { fn f() { tokio::task::spawn_blocking(|| 1); } }",
            "impl X { impl_one! { pub fn f(&self) { self.rt.block_on(self.g()); } } }",
            "async fn f() { tokio::select! { _ = a => { h.block_on(b); } } }",
        ] {
            let found = scan_data_source(DATA, hop);
            assert_eq!(found.len(), 1, "{hop}: {found:?}");
        }
        for hop in [
            "impl_one! { fn f() { on_plugin_thread(|| ()); } }",
            "async fn f() { tokio::select! { _ = a => { on_plugin_thread(|| ()); } } }",
            "impl_one! { fn f(vt: &Vt) -> u32 { (vt.resume)(1) } }",
        ] {
            let found = scan_source(HOST, hop);
            assert_eq!(found.len(), 1, "{hop}: {found:?}");
        }
    }

    #[test]
    fn fix1_only_the_guard_closure_on_its_own_thread_is_guarded() {
        for raw in [
            "fn f() { entry::guard((vt.slot)(1), 1, None, |out| 0); }",
            "fn f() { entry::guard(o, 1, None, |out| h.spawn_blocking(move || (vt.f)(out))); }",
        ] {
            let found = scan_source(HOST, raw);
            assert_eq!(found.len(), 1, "{raw}: {found:?}");
            assert!(found[0].contains("a raw vtable call"), "{found:?}");
        }
    }

    #[test]
    fn fix1_an_optional_vtable_slot_call_is_a_raw_call() {
        for call in [
            "(vt.f.unwrap())(1)",
            "(vt.f.expect(\"x\"))(1)",
            "(vt.f?)(1)",
        ] {
            let found = scan_source(HOST, &format!("fn f() {{ {call}; }}"));
            assert_eq!(found.len(), 1, "{call}: {found:?}");
            let guarded = format!("fn f() {{ entry::guard(o, 1, None, |out| {call}); }}");
            assert!(scan_source(HOST, &guarded).is_empty(), "{call}");
        }
    }

    #[test]
    fn fix1_the_hop_allow_list_names_the_shipped_loader() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        assert!(root.join(STAGE).is_file(), "{STAGE} does not exist");
        assert!(
            SCOPE.iter().any(|scope| STAGE.starts_with(*scope)),
            "{STAGE} is not scanned"
        );
        assert_eq!(
            scan_source(STAGE, "fn sweep() { on_worker(|| ()); }").len(),
            1
        );
        assert!(scan_source(STAGE, "fn open_and_admit() { on_worker(|| ()); }").is_empty());
    }

    #[test]
    fn fix1_every_data_path_exemption_names_a_scanned_file() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (file, function, _) in DATA_ALLOW {
            assert!(
                root.join(file).is_file(),
                "{file} ({function}) does not exist"
            );
            assert!(
                DATA_PATH.iter().any(|scope| file.starts_with(*scope)),
                "{file} ({function}) is not scanned"
            );
        }
    }

    #[test]
    fn the_tree_has_no_hop() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let findings = scan_tree(&root).expect("scan");
        assert!(findings.is_empty(), "{}", findings.join("\n"));
    }
}
