// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admission gate's stated policy ([`super::AdmissionGate`]), checked step by step rather than
//! by timing: admissions share it, and once a publication is waiting no new admission enters
//! before the publication has had it.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::AdmissionGate;

#[test]
fn admissions_hold_the_gate_side_by_side() {
    let gate = AdmissionGate::default();
    let held = gate.shared();
    std::thread::scope(|scope| {
        scope
            .spawn(|| drop(gate.shared()))
            .join()
            .expect("a second admission enters while the first is deciding");
    });
    drop(held);
}

#[test]
fn a_waiting_publication_enters_before_any_admission_that_arrives_after_it() {
    let gate = AdmissionGate::default();
    // The order each party entered the gate in, from 1.
    let order = AtomicU64::new(0);
    let publication_at = AtomicU64::new(0);
    let late_admission_at = AtomicU64::new(0);

    let inside = gate.shared();
    std::thread::scope(|scope| {
        let (gate, order) = (&gate, &order);
        let (publication_at, late_admission_at) = (&publication_at, &late_admission_at);
        let publication = scope.spawn(move || {
            let held = gate.exclusive();
            publication_at.store(order.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            drop(held);
        });
        // The publication is waiting once it has raised `waiting` (it holds `turn` and is asking
        // for the gate the admission above still holds).
        while !gate.waiting.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        let late = scope.spawn(move || {
            let held = gate.shared();
            late_admission_at.store(order.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            drop(held);
        });
        // However long the late admission is given, it does not get in ahead of the publication.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            late_admission_at.load(Ordering::SeqCst),
            0,
            "an admission arriving after a waiting publication entered before it"
        );
        assert_eq!(publication_at.load(Ordering::SeqCst), 0);
        // The admission already deciding finishes; the publication enters, then the late one.
        drop(inside);
        publication.join().expect("the publication completes");
        late.join().expect("the late admission completes");
    });
    assert_eq!(publication_at.load(Ordering::SeqCst), 1);
    assert_eq!(late_admission_at.load(Ordering::SeqCst), 2);
    assert!(!gate.waiting.load(Ordering::SeqCst), "nothing waits after");
}

#[test]
fn a_panic_inside_a_publication_leaves_the_gate_usable() {
    let gate = AdmissionGate::default();
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = gate.exclusive();
        panic!("injected inside the exclusive section");
    }));
    assert!(panicked.is_err());
    assert!(!gate.waiting.load(Ordering::SeqCst));
    drop(gate.shared());
    drop(gate.exclusive());
}

/// The exclusive section holds every admission on every core, so it calls no plugin and waits for
/// no store: a plugin crossing or a store round trip tallied inside it panics in a test build,
/// naming the section, and is recorded. The same work outside it, or beside an admission's shared
/// hold, is not refused. (The served test drives a full config publish and a revocation publish
/// under the same guard: `admin_authority_changes`.)
#[test]
fn a_plugin_call_or_a_store_round_trip_inside_the_exclusive_section_panics() {
    use busbar_contract::work_count::{quiet_breaches, tally, Work};
    let gate = AdmissionGate::default();
    let work = [Work::Crossing, Work::CrossingOf(1), Work::StoreRoundTrip];
    let before = quiet_breaches().len();
    for each in work {
        let breached = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = gate.exclusive();
            tally(each);
        }))
        .expect_err("a plugin crossing or store round trip inside the exclusive section panics");
        let message = breached
            .downcast_ref::<String>()
            .map(String::as_str)
            .unwrap_or_default();
        assert!(
            message.contains(super::PUBLICATION_SECTION),
            "the panic names the section: {message}"
        );
        assert!(!gate.waiting.load(Ordering::SeqCst), "the gate is released");
    }
    assert_eq!(
        quiet_breaches().len() - before,
        work.len(),
        "each breach is recorded"
    );
    for each in work {
        tally(each);
        let _admitting = gate.shared();
        tally(each);
    }
    drop(gate.exclusive());
}

/// Every function that holds the gate exclusively (`AdmissionGate::exclusive`, reachable only from
/// `state.rs` and `state/`) is synchronous, and between taking the hold and dropping it awaits
/// nothing, starts no async block and blocks on no future or channel: a later `await` in a
/// publication's exclusive section fails here, not in production as every admission stalling.
#[test]
fn every_exclusive_hold_is_synchronous_and_awaits_or_blocks_on_nothing() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![src.join("state.rs")];
    for entry in std::fs::read_dir(src.join("state")).expect("read src/state") {
        let path = entry.expect("a src/state entry").path();
        if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
    let mut holders = Vec::new();
    let mut refusals = Vec::new();
    for path in &files {
        let text = std::fs::read_to_string(path).expect("read a state source");
        let file = syn::parse_file(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let mut holds = ExclusiveHolds {
            file: path.display().to_string(),
            holders: &mut holders,
            refusals: &mut refusals,
        };
        syn::visit::Visit::visit_file(&mut holds, &file);
    }
    assert!(
        holders
            .iter()
            .any(|holder| holder.ends_with("::swap_with_commit")),
        "the scan finds the publication's hold (AppHandle::swap_with_commit); found {holders:?}"
    );
    assert!(refusals.is_empty(), "{}", refusals.join("\n"));
}

/// Calls that wait for a future or a channel from synchronous code.
const BLOCKING: &[&str] = &[
    "block_on",
    "block_in_place",
    "blocking_lock",
    "blocking_read",
    "blocking_write",
    "blocking_recv",
    "blocking_send",
    "recv_timeout",
];

struct ExclusiveHolds<'a> {
    file: String,
    holders: &'a mut Vec<String>,
    refusals: &'a mut Vec<String>,
}

impl ExclusiveHolds<'_> {
    fn check(&mut self, name: &syn::Ident, sig: &syn::Signature, body: &syn::Block) {
        let Some(start) = body.stmts.iter().position(takes_exclusive) else {
            return;
        };
        let at = format!("{}::{name}", self.file);
        if sig.asyncness.is_some() {
            self.refusals.push(format!(
                "{at}: holds the admission gate exclusively in an async fn (the hold must not \
                 cross an await)"
            ));
        }
        // The section runs from the statement that takes the hold to the `drop` of its binding,
        // or to the end of the function when it is not dropped by name.
        let held = match &body.stmts[start] {
            syn::Stmt::Local(local) => match &local.pat {
                syn::Pat::Ident(ident) => Some(ident.ident.clone()),
                _ => None,
            },
            _ => None,
        };
        let end = held
            .as_ref()
            .and_then(|held| {
                body.stmts[start..]
                    .iter()
                    .position(|stmt| drops(stmt, held))
                    .map(|offset| start + offset)
            })
            .unwrap_or(body.stmts.len() - 1);
        let mut forbidden = Forbidden(Vec::new());
        for stmt in &body.stmts[start..=end] {
            syn::visit::Visit::visit_stmt(&mut forbidden, stmt);
        }
        for (line, what) in forbidden.0 {
            self.refusals.push(format!(
                "{}:{line}: {what} inside the exclusive section of {name}: every admission on \
                 every core waits on it",
                self.file
            ));
        }
        self.holders.push(at);
    }
}

impl<'ast> syn::visit::Visit<'ast> for ExclusiveHolds<'_> {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.check(&node.sig.ident, &node.sig, &node.block);
        syn::visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.check(&node.sig.ident, &node.sig, &node.block);
        syn::visit::visit_impl_item_fn(self, node);
    }
}

/// Whether `stmt` calls `.exclusive()` (the admission gate's only exclusive entry).
fn takes_exclusive(stmt: &syn::Stmt) -> bool {
    struct Find(bool);
    impl<'ast> syn::visit::Visit<'ast> for Find {
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            self.0 |= node.method == "exclusive" && node.args.is_empty();
            syn::visit::visit_expr_method_call(self, node);
        }
    }
    let mut find = Find(false);
    syn::visit::Visit::visit_stmt(&mut find, stmt);
    find.0
}

/// Whether `stmt` is `drop(held);`.
fn drops(stmt: &syn::Stmt, held: &syn::Ident) -> bool {
    let syn::Stmt::Expr(syn::Expr::Call(call), _) = stmt else {
        return false;
    };
    let syn::Expr::Path(func) = &*call.func else {
        return false;
    };
    func.path.is_ident("drop")
        && call.args.len() == 1
        && matches!(&call.args[0], syn::Expr::Path(arg) if arg.path.is_ident(held))
}

/// Each await, async block and blocking call, by line.
struct Forbidden(Vec<(usize, String)>);

impl<'ast> syn::visit::Visit<'ast> for Forbidden {
    fn visit_expr_await(&mut self, node: &'ast syn::ExprAwait) {
        let line = syn::spanned::Spanned::span(&node.await_token).start().line;
        self.0.push((line, "an `.await`".into()));
        syn::visit::visit_expr_await(self, node);
    }

    fn visit_expr_async(&mut self, node: &'ast syn::ExprAsync) {
        let line = syn::spanned::Spanned::span(&node.async_token).start().line;
        self.0.push((line, "an async block".into()));
        syn::visit::visit_expr_async(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if BLOCKING.iter().any(|name| node.method == name) {
            let line = node.method.span().start().line;
            self.0
                .push((line, format!("a blocking `.{}()`", node.method)));
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(func) = &*node.func {
            if let Some(last) = func.path.segments.last() {
                if BLOCKING.iter().any(|name| last.ident == name) {
                    let line = last.ident.span().start().line;
                    self.0
                        .push((line, format!("a blocking `{}()`", last.ident)));
                }
            }
        }
        syn::visit::visit_expr_call(self, node);
    }
}

const NO_SHARED_LOCK_CHILD: &str = "BUSBAR_ADMISSION_NO_SHARED_LOCK_CHILD";
const NO_SHARED_LOCK_WITNESS: &str = "admission shared-lock count fixture completed";
/// Admissions measured.
const MEASURED: u64 = 1_000;

/// An admission (`AppHandle::admit_current`, once per request on every route class) takes no
/// lock another core takes: it reads the published generation's snapshot and writes nothing
/// shared, so the shared-lock count (`Work::SharedLock`) it adds per request is 0, admitted or
/// refused stale. The counters are process-wide, so the count runs alone in its own child.
#[test]
fn an_admission_takes_no_shared_lock() {
    use busbar_contract::work_count::Tally;
    use std::sync::Arc;
    if std::env::var_os(NO_SHARED_LOCK_CHILD).is_none() {
        let current = std::thread::current();
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", current.name().expect("test name"), "--nocapture"])
            .env(NO_SHARED_LOCK_CHILD, "1")
            .output()
            .expect("run the shared-lock count in its own process");
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains(NO_SHARED_LOCK_WITNESS),
            "shared-lock count fixture failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }
    let app = crate::inbound::native::tests::app();
    let live = crate::state::AppHandle::new(Arc::clone(&app));
    let replaced = Arc::new((*app).clone());
    let before = Tally::now();
    for id in 1..=MEASURED {
        let invocation = crate::state::InvocationId::from_request_id(
            std::num::NonZeroU64::new(id).expect("ids start at 1"),
        );
        live.admit_current(&app, invocation, |_| Ok::<(), ()>(()))
            .unwrap_or_else(|_| panic!("admitted under the serving generation"));
        assert!(
            live.admit_current(&replaced, invocation, |_| Ok::<(), ()>(()))
                .is_err(),
            "a generation that never served is refused"
        );
    }
    let took = Tally::now().since(before).shared_locks;
    println!(
        "WORK-COUNT section=admission shared_locks_per_request={}",
        took / MEASURED
    );
    assert_eq!(
        took, 0,
        "{took} shared-lock takes over {MEASURED} admitted and {MEASURED} stale admissions: the \
         admission takes a lock another core holds"
    );
    println!("{NO_SHARED_LOCK_WITNESS}");
}
