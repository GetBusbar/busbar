// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE SWITCH boot step (D1): a pre-release custody scan that cannot complete refuses the boot,
//! coded; it is never read as "none found".

use busbar_contract::kinds::StoreError;
use busbar_kernel::governance::persistence::custody_leftover::CustodyLeftover;

use super::refuse_leftover_custody;

/// A store whose generation moves on every page answers StaleScan after the scan's bounded
/// retries (B5D: `StoreError::Rejected("custody scan: StaleScan")`): the boot is refused.
#[test]
fn a_store_that_changes_generation_on_every_page_refuses_the_boot() {
    let refused =
        refuse_leftover_custody(Err(StoreError::Rejected("custody scan: StaleScan".into())))
            .expect_err("a scan that could not complete never passes as none found");
    assert!(refused.contains("could not complete"), "{refused}");
    assert!(refused.contains("StaleScan"), "{refused}");
    for unavailable in [StoreError::Unavailable, StoreError::Timeout] {
        assert!(refuse_leftover_custody(Err(unavailable)).is_err());
    }
}

#[test]
fn leftover_custody_refuses_with_busbar_9029_and_none_found_passes() {
    assert_eq!(refuse_leftover_custody(Ok(None)), Ok(()));
    let refused = refuse_leftover_custody(Ok(Some(CustodyLeftover {
        namespace: "busbar.unitcp.v1",
        count: 2,
        more: false,
        first_key: Vec::new(),
    })))
    .expect_err("custody refuses");
    assert!(refused.contains("BUSBAR-9029"), "{refused}");
}

const BOOT_RS: &str = include_str!("../boot.rs");
const MAIN_RS: &str = include_str!("../../main.rs");
const DURABILITY_RS: &str = include_str!("../durability/mod.rs");

/// The production text of a source file: everything before its first `#[cfg(test)]` module line.
fn production(source: &str) -> &str {
    source
        .split("#[cfg(test)]\n#[path")
        .next()
        .unwrap_or(source)
}

fn at(source: &str, needle: &str) -> usize {
    production(source)
        .find(needle)
        .unwrap_or_else(|| panic!("`{needle}` is not in the production source"))
}

/// THE SWITCH point 1 (f): the cold read of other nodes' spend is the tick's, not dropped at boot.
/// Boot hands the `ColdReads` hydrate returned to the node book; main takes it from the Ready book
/// and runs the cold-read loop on the control runtime (one `cold_read_tick` per tick, every
/// `usage_flush_interval_ms`, off the request path: no listener or data worker calls it).
#[test]
fn the_cold_read_tick_runs_off_the_request_path() {
    assert!(
        !production(BOOT_RS).contains("let _cold_reads"),
        "boot drops the ColdReads hydrate returned: other nodes' spend is never merged"
    );
    assert!(production(BOOT_RS).contains("cold_reads: Some("));
    assert!(DURABILITY_RS.contains(".cold_read_tick(&mut reads"));
    let loop_at = at(MAIN_RS, "run_cold_reads(");
    assert!(
        at(MAIN_RS, "boot_app.take()") < loop_at,
        "the loop starts from the Ready book"
    );
    for source in [include_str!("../listener_native_serve.rs")] {
        assert!(!production(source).contains("cold_read_tick"));
    }
}

const CUSTODY_RS: &str = include_str!(
    "../../../../busbar-kernel/src/off_path/governance/persistence/custody_leftover.rs"
);
const MIGRATION_MD: &str = include_str!("../../../../../docs/migration-1.6.md");

/// THE SWITCH point 1 (D1): boot runs the pre-release custody scan and refuses on its answer
/// BEFORE the book writes anything (B6, designer full read 23:00 area 6: before it takes its node,
/// keeps the deployment id and advances the config generation), before the journal opens, before
/// the money writer and the seam's sink are bound and before the book is Ready; main serves (the
/// listeners bind) only from the Ready book.
#[test]
fn boot_refuses_leftover_custody_before_the_cold_path_writes_and_before_any_listener() {
    let scan = at(
        BOOT_RS,
        "super::boot_app::refuse_leftover_custody(\n            busbar_kernel::governance::persistence::custody_leftover::leftover_custody(&self.core)",
    );
    for later in [
        "super::durability::take_node(",
        "self.identity.keep_deployment_id()",
        "publish_live(",
        ".advance_generation(",
        "RuntimeJournal::open(",
        "MoneyWriter::open(",
        "seam::install_sink(",
        ".hydrate_node_budgets(",
        "self.phase = BookPhase::Ready;",
    ] {
        assert!(
            scan < at(BOOT_RS, later),
            "the custody scan runs before `{later}`"
        );
    }
    assert!(
        production(BOOT_RS)[scan..].contains(")?;"),
        "a refusal ends the boot"
    );
    assert!(at(MAIN_RS, "boot_app.take()") < at(MAIN_RS, "root::serve::compose("));
}

/// Designer binding (money/DG): docs/migration-1.6.md's BUSBAR-9029 sentence states what the
/// boot does. The sentence says a store holding any fleet cap record a 1.6.0 development build
/// wrote is refused at boot as BUSBAR-9029; the boot scan reads the fleet cap namespace and its
/// refusal for that family is BUSBAR-9029, and boot refuses on it (test above).
#[test]
fn the_migration_guide_9029_sentence_is_what_the_boot_does() {
    let text = MIGRATION_MD
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let sentence = text
        .split(". ")
        .find(|sentence| sentence.contains("BUSBAR-9029"))
        .expect("the migration guide names BUSBAR-9029");
    assert!(sentence.contains("fleet cap record"), "{sentence}");
    assert!(sentence.contains("refused at boot"), "{sentence}");
    let scan = CUSTODY_RS
        .split("pub async fn leftover_custody(")
        .nth(1)
        .and_then(|body| body.split("\n}\n").next())
        .expect("leftover_custody");
    assert!(scan.contains("fleet_cap_records(store)"), "{scan}");
    let refused = refuse_leftover_custody(Ok(Some(CustodyLeftover {
        namespace: "busbar.fleetcap1",
        count: 1,
        more: false,
        first_key: Vec::new(),
    })))
    .expect_err("a pre-release fleet cap record refuses the boot");
    assert!(refused.contains("BUSBAR-9029"), "{refused}");
}
