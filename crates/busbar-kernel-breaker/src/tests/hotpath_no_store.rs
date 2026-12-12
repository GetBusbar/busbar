// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GAP-021-05: the stores' cards say "no store read/write on the hot path". The budget a request
//! spends is an in-memory atomic; no store commit or read happens while a request spends it. The
//! durable copy is written off the request path (the balance is restored at boot via `restore`).
//!
//! The proof has three parts: the spend is a pure in-memory operation (behaviour), the breaker
//! crate cannot reach a store (its dependency list), and the spend code names no store operation
//! (the source of both spend entry points, including the root adapter the request path calls).

use crate::budget::LifetimeBudget;
use crate::{BreakerUnit, DestinationId};

/// Words that mean a durable-store read or write. Atomics' own `.store(` is not one of them, so
/// only the capitalised kind, the commit verb and the I/O modules are refused.
const STORE_WORDS: &[&str] = &[
    "commit(", "Store", "Wal", "wal::", "std::fs", "std::net", "sqlite", "postgres", "valkey",
    "mysql", "block_on", ".await",
];

/// The code lines of `src` (full-line comments dropped: they may talk about the store).
fn code_of(src: &str) -> String {
    src.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn assert_names_no_store(what: &str, code: &str) {
    for word in STORE_WORDS {
        assert!(
            !code.contains(word),
            "{what} names `{word}`: a budget spend must touch no store (GAP-021-05)"
        );
    }
}

#[test]
fn spending_a_budget_is_in_memory_only() {
    // Every spend, debit and refund resolves on the atomics alone: a run of them leaves the
    // balance exactly as arithmetic says, with nothing to flush and nothing to wait on.
    let budget = LifetimeBudget::limited(1000);
    for _ in 0..600 {
        assert!(budget.spend());
    }
    assert_eq!(budget.remaining(), Some(400));
    for _ in 0..100 {
        budget.refund();
    }
    assert_eq!(budget.remaining(), Some(500));

    let unit = BreakerUnit::new();
    let d = DestinationId::new(0);
    assert!(
        unit.spend_budget(d),
        "an undeclared destination spends freely, in memory"
    );
}

#[test]
fn breaker_crate_has_no_store_dependency() {
    let manifest = include_str!("../../Cargo.toml");
    let deps: Vec<&str> = manifest
        .split("\n[")
        .find(|s| s.starts_with("dependencies]"))
        .expect("a [dependencies] table")
        .lines()
        .skip(1)
        .filter(|l| l.contains('='))
        .map(|l| l.split('=').next().unwrap().trim())
        .collect();
    assert_eq!(
        deps,
        ["busbar-contract", "foldhash"],
        "the breaker unit holds the in-memory budget; a new dependency (a store client?) needs \
         this test and the stores' hot-path wording re-checked (GAP-021-05)"
    );
}

#[test]
fn budget_spend_code_names_no_store_operation() {
    assert_names_no_store("budget.rs", &code_of(include_str!("../budget.rs")));

    let lib = include_str!("../lib.rs");
    let body = lib
        .split("pub fn spend_budget(")
        .nth(1)
        .and_then(|s| s.split("pub fn refund_budget(").next())
        .expect("BreakerUnit::spend_budget");
    assert_names_no_store("BreakerUnit::spend_budget", &code_of(body));
}

#[test]
fn root_adapter_spend_budget_names_no_store_operation() {
    // The request path checks and reserves budgets in-memory through rc3's ledger admission.
    let audit = include_str!("../../../busbar-engine/src/audit.rs");
    let body = audit
        .split(
            "pub fn admit(&self, group: Option<&str>, money: bool) -> Result<Hold<'_>, Refused> {",
        )
        .nth(1)
        .and_then(|s| s.split("pub fn group_usage(").next())
        .expect("Ledger::admit");
    assert!(
        body.contains("Metric::Budget"),
        "the admission path checks in-memory budgets"
    );
    assert_names_no_store("rc3 Ledger::admit", &code_of(body));
}
