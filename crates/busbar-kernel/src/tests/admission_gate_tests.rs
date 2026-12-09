// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The admission gate's stated policy ([`super::AdmissionGate`]), checked step by step rather than
//! by timing: admissions never wait on each other, a publication never waits for an admission, a
//! decision a publication overlapped is not taken as it stands, and none begins while a
//! publication's section is open.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use super::AdmissionGate;

#[test]
fn admissions_decide_side_by_side() {
    let gate = AdmissionGate::default();
    let at = gate.begin();
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let other = gate.begin();
                assert!(gate.unchanged(other));
            })
            .join()
            .expect("a second admission decides while the first is deciding");
    });
    assert!(gate.unchanged(at), "an admission does not disturb another");
}

#[test]
fn a_publication_never_waits_for_an_admission_and_the_overlapped_decision_does_not_stand() {
    let gate = AdmissionGate::default();
    let deciding = gate.begin();
    // The publication's section opens and ends while the admission is still deciding.
    std::thread::scope(|scope| {
        scope
            .spawn(|| drop(gate.publishing()))
            .join()
            .expect("the publication completes while an admission decides");
    });
    assert!(
        !gate.unchanged(deciding),
        "a decision a publication overlapped stands as it was taken"
    );
    let after = gate.begin();
    assert!(
        gate.unchanged(after),
        "a decision after the publication stands"
    );
}

#[test]
fn no_admission_begins_while_a_publication_section_is_open() {
    let gate = AdmissionGate::default();
    let began = AtomicBool::new(false);
    let section = gate.publishing();
    assert!(gate.open());
    std::thread::scope(|scope| {
        let (gate, began) = (&gate, &began);
        let late = scope.spawn(move || {
            let at = gate.begin();
            began.store(true, Ordering::SeqCst);
            at
        });
        // However long the late admission is given, it does not begin inside the section.
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !began.load(Ordering::SeqCst),
            "an admission began inside a publication's section"
        );
        drop(section);
        let at = late
            .join()
            .expect("the late admission begins once the section ends");
        assert!(
            gate.unchanged(at),
            "it decides under the published generation"
        );
    });
    assert!(!gate.open(), "nothing is open after");
}

#[test]
fn a_panic_inside_a_publication_ends_its_section() {
    let gate = AdmissionGate::default();
    let before = gate.begin();
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = gate.publishing();
        panic!("injected inside the exclusive section");
    }));
    assert!(panicked.is_err());
    assert!(!gate.open());
    assert!(
        !gate.unchanged(before),
        "a decision the panicked section overlapped does not stand"
    );
    let at = gate.begin();
    assert!(gate.unchanged(at));
    drop(gate.publishing());
}

/// A writer section that is not a publication (the selected-policy rate reservation and commit)
/// excludes publications only: an admission neither waits for it nor is judged again for it.
#[test]
fn a_rate_reservation_section_neither_delays_nor_invalidates_an_admission() {
    let gate = AdmissionGate::default();
    let before = gate.begin();
    let held = gate.exclusive();
    assert!(!gate.open(), "a reservation opens no publication section");
    let during = gate.begin();
    assert!(gate.unchanged(before) && gate.unchanged(during));
    drop(held);
    assert!(gate.unchanged(before));
}

/// The exclusive section delays every admission arriving on every core, so it calls no plugin and
/// waits for no store: a plugin crossing or a store round trip tallied inside it panics in a test
/// build, naming the section, and is recorded. The same work outside it, or during an admission's
/// decision, is not refused. (The served test drives a full config publish and a revocation
/// publish under the same guard: `admin_authority_changes`.)
#[test]
fn a_plugin_call_or_a_store_round_trip_inside_the_exclusive_section_panics() {
    use busbar_contract::work_count::{quiet_breaches, tally, Work};
    let gate = AdmissionGate::default();
    let work = [Work::Crossing, Work::CrossingOf(1), Work::StoreRoundTrip];
    let before = quiet_breaches().len();
    for (publication, each) in [false, true].into_iter().flat_map(|p| work.map(|w| (p, w))) {
        let breached = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _held = if publication {
                gate.publishing()
            } else {
                gate.exclusive()
            };
            tally(each);
        }))
        .expect_err("a plugin crossing or store round trip inside the exclusive section panics");
        let message = breached
            .downcast_ref::<String>()
            .map(String::as_str)
            .unwrap_or_default();
        assert!(
            message.contains(if publication {
                super::PUBLICATION_SECTION
            } else {
                super::RESERVATION_SECTION
            }),
            "the panic names its section: {message}"
        );
        assert!(!gate.open(), "the section is ended");
    }
    assert_eq!(
        quiet_breaches().len() - before,
        2 * work.len(),
        "each breach is recorded"
    );
    for each in work {
        tally(each);
        let at = gate.begin();
        tally(each);
        assert!(gate.unchanged(at));
    }
    drop(gate.exclusive());
}

/// Every function that holds the gate exclusively (`AdmissionGate::exclusive` or `publishing`,
/// reachable only from `state.rs` and `state/`) is synchronous, and between taking the hold and
/// dropping it awaits nothing, starts no async block and blocks on no future or channel: a later
/// `await` in a writer's exclusive section fails here, not in production as admissions stalling.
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

/// Whether `stmt` calls `.exclusive()` or `.publishing()` (the admission gate's exclusive entries).
fn takes_exclusive(stmt: &syn::Stmt) -> bool {
    struct Find(bool);
    impl<'ast> syn::visit::Visit<'ast> for Find {
        fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
            self.0 |=
                (node.method == "exclusive" || node.method == "publishing") && node.args.is_empty();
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

/// The admission gate (`AppHandle::admit_current`, once per request on every route class) takes
/// no lock another core takes: around a decision that reads nothing shared, the shared-lock count
/// (`Work::SharedLock`) it adds per request is 0, admitted or refused stale. (A real decision
/// adds what it reads: see the role-binding key table test below.) The counters are
/// process-wide, so the count runs alone in its own child.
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

const OVERLAP_CHILD: &str = "BUSBAR_ADMISSION_OVERLAPPED_DECISION_CHILD";
const OVERLAP_WITNESS: &str = "admission overlapped decision fixture completed";

/// A decision a publication overlaps is not taken as it stands: here the publication lands from
/// inside `authorize` itself (with a lock gate this deadlocks; with the sequence it completes), so
/// `authorize` answered from the generation being replaced. The admission is judged again and,
/// holding the replaced generation, refused stale, never admitted on what it read; the next
/// admission under the published generation is admitted.
#[test]
fn a_decision_a_publication_overlaps_is_judged_again_and_refused_stale() {
    use crate::state::{AdmissionRefusal, AppHandle, InvocationId};
    use std::sync::Arc;
    if std::env::var_os(OVERLAP_CHILD).is_none() {
        let current = std::thread::current();
        let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
            .args(["--exact", current.name().expect("test name"), "--nocapture"])
            .env(OVERLAP_CHILD, "1")
            .output()
            .expect("run the overlapped decision in its own process");
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains(OVERLAP_WITNESS),
            "overlapped decision fixture failed: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }
    let invocation =
        |id| InvocationId::from_request_id(std::num::NonZeroU64::new(id).expect("ids start at 1"));
    let first = crate::inbound::native::tests::app();
    let live = AppHandle::new(Arc::clone(&first));
    let next = Arc::new((*first).clone());
    let mut decisions = 0;
    let mut publish = Some(Arc::clone(&next));
    let overlapped = live.admit_current(&first, invocation(1), |_| {
        decisions += 1;
        if let Some(next) = publish.take() {
            live.swap_with_commit(next, None, Some(1), || Ok(None), &mut false)
                .unwrap_or_else(|why| panic!("the overlapping publication lands: {why}"));
        }
        Ok::<(), ()>(())
    });
    assert!(
        matches!(overlapped, Err(AdmissionRefusal::StaleGeneration)),
        "a decision a publication overlapped was admitted on the replaced generation"
    );
    assert_eq!(
        decisions, 1,
        "judged again from the generation check, which refuses it"
    );
    assert!(Arc::ptr_eq(&live.load(), &next));
    live.admit_current(&next, invocation(2), |_| Ok::<(), ()>(()))
        .unwrap_or_else(|_| panic!("admitted under the published generation"));
    println!("{OVERLAP_WITNESS}");
}

/// Run the calling test alone in its own child process (the work counters are process-wide):
/// `true` in the child, which runs the body and prints `witness`; in the parent, runs the child,
/// requires it to pass and print `witness`, and answers `false`.
fn in_own_process(child: &str, witness: &str) -> bool {
    if std::env::var_os(child).is_some() {
        return true;
    }
    let current = std::thread::current();
    let output = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", current.name().expect("test name"), "--nocapture"])
        .env(child, "1")
        .output()
        .expect("run the fixture in its own process");
    assert!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains(witness),
        "fixture failed: {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    false
}

/// The shared-lock takes of one admission with a real decision: the role-binding key the
/// principal is admitted as (`App::bound_key`, what `governed_key` asks for every principal a
/// role binding grants). Once the principal is bound, a hit reads the generation's key table
/// without a lock (`state/bound_keys.rs`): 0 per admission. ONCE row: "bound_keys read lock per
/// admission: 1 shared RMW -> 0".
#[test]
fn an_admission_with_a_role_binding_key_takes_no_shared_lock() {
    use busbar_contract::work_count::Tally;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    const CHILD: &str = "BUSBAR_ADMISSION_KEY_TABLE_LOCK_CHILD";
    const WITNESS: &str = "admission key table lock fixture completed";
    if !in_own_process(CHILD, WITNESS) {
        return;
    }
    let mut app = (*crate::inbound::native::tests::app()).clone();
    app.rebind(BTreeMap::from([(
        crate::auth::native_chain::ANONYMOUS.into(),
        BTreeMap::from([(
            crate::config::auth::UNGOVERNED_ROLE.into(),
            crate::config::RoleBindingCfg {
                group: Some("g".into()),
                admin_scope: None,
                verbs: None,
                plane_grants: BTreeMap::new(),
                caller_credential_sets: Vec::new(),
            },
        )]),
    )]));
    let app = Arc::new(app);
    let live = crate::state::AppHandle::new(Arc::clone(&app));
    let decide = |app: &crate::state::App| {
        app.bound_key(
            crate::auth::native_chain::ANONYMOUS,
            "anonymous",
            std::iter::empty::<&str>,
        )
        .map(|_| ())
        .ok_or("the generation's bindings bind the anonymous principal")
    };
    let invocation = |id| {
        crate::state::InvocationId::from_request_id(
            std::num::NonZeroU64::new(id).expect("ids start at 1"),
        )
    };
    // The first sight binds the key (once per principal per generation; not measured).
    live.admit_current(&app, invocation(1), decide)
        .unwrap_or_else(|_| panic!("admitted under the serving generation"));
    let before = Tally::now();
    for id in 2..=MEASURED + 1 {
        live.admit_current(&app, invocation(id), decide)
            .unwrap_or_else(|_| panic!("admitted under the serving generation"));
    }
    let took = Tally::now().since(before).shared_locks;
    println!(
        "WORK-COUNT section=admission bound_key_shared_locks_per_request={}",
        took / MEASURED
    );
    assert_eq!(
        took, 0,
        "{took} shared-lock takes over {MEASURED} admissions with a role-binding key: a hit in \
         the key table takes a lock every core takes"
    );
    println!("{WITNESS}");
}

/// ADMIT-SNAPSHOT binding 2: a decision pass may be discarded and run again, so `authorize`
/// only reads. A test build enforces it as it does for the publication section: `authorize` runs
/// inside a quiet section (`busbar_contract::work_count::quiet`), so a plugin crossing or a store
/// round trip inside it panics, naming the admission's decision, and the same work outside it does
/// not.
#[test]
fn a_plugin_call_or_a_store_round_trip_inside_authorize_panics() {
    use busbar_contract::work_count::{tally, Work};
    use std::sync::Arc;
    let app = crate::inbound::native::tests::app();
    let live = crate::state::AppHandle::new(Arc::clone(&app));
    let work = [Work::Crossing, Work::CrossingOf(1), Work::StoreRoundTrip];
    for (id, each) in (1..).zip(work) {
        let invocation = crate::state::InvocationId::from_request_id(
            std::num::NonZeroU64::new(id).expect("ids start at 1"),
        );
        let breached = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = live.admit_current(&app, invocation, |_| {
                tally(each);
                Ok::<(), ()>(())
            });
        }))
        .expect_err("a plugin crossing or store round trip inside authorize panics");
        let message = breached
            .downcast_ref::<String>()
            .map(String::as_str)
            .unwrap_or_default();
        assert!(
            message.contains("admit_current"),
            "the panic names the admission's decision: {message}"
        );
    }
    for (id, each) in (10..).zip(work) {
        tally(each);
        let invocation = crate::state::InvocationId::from_request_id(
            std::num::NonZeroU64::new(id).expect("ids start at 1"),
        );
        live.admit_current(&app, invocation, |_| Ok::<(), ()>(()))
            .unwrap_or_else(|_| panic!("admitted under the serving generation"));
        tally(each);
    }
}

/// An admission that finds a publication section open spins 64 times before it waits on the section's
/// turn (one under loom, which explores each spin): the bound is pinned, and an admission on a gate with no
/// section open does not spin at all.
#[test]
fn an_admission_spins_sixty_four_times_on_an_open_section_before_it_waits() {
    let pinned = if cfg!(feature = "loom") { 1 } else { 64 };
    assert_eq!(super::SPINS_BEFORE_WAIT, pinned);
    let gate = AdmissionGate::default();
    let at = gate.begin();
    assert_eq!(
        at & 1,
        0,
        "no section is open: the admission decides at once"
    );
    assert!(gate.unchanged(at));
}
