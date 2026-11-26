// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AN IMPORTED 1.5.5 STORE'S OPEN WINDOW IS WHAT COLD ADMISSION JUDGES (money; designer's freeze
//! claim i1). A 1.5.5 node writes no lease row and no native record: its records enter 1.6.0 only by
//! IMPORT, as its store's data step leaves them (every 1.6.0 store emits the 1.5.5 ledger as legacy
//! rows, `R0_ROW` under their `R0_HEAD`). Here a 1.5.5 SQLite ledger holds 9 requests of a group's
//! 10-a-day cap in the CURRENT day, one lane's counts and the day's metering row beside them. The
//! records step converts it into the frozen shared base (`busbar.usage.v1`), the 1.6.0 node then
//! boots on that store as the book does (`boot.rs` `BookPreparation::run`, Hydrate phase:
//! `GovState::hydrate_node_budgets` for a fresh journal node) and admits through `try_admit`.
//!
//! Asserted: the one reader (`governance::batch::bucket_totals`, what hydrate reads) reads exactly
//! the imported figures (requests, billable requests and the lane's counts, nothing lost, nothing
//! twice: the metering row does not reach the cap's cell); the request that fits the remainder (the
//! 10th) is admitted; the next (the 11th) is refused `requests`, as a 1.5.5 node would have refused
//! it. Judged twice: by the node's own cap check alone, and with fleet-exact hard caps on (what a
//! durable store runs: `appbuild.rs` `enable_fleet_caps` for every store that is not ephemeral),
//! where the fleet ledger may grant only the remainder.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use busbar_contract::persistence::cells::{self, Cell, IMPORT_NS};
use busbar_contract::persistence::NamespaceId;
use busbar_contract::records::VirtualKey;
use busbar_contract::secure::SecureVec;
use busbar_kernel::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
use busbar_kernel::cost::CostBasis;
use busbar_kernel::governance::{budget_window, GovState, LimitBlocked};
use busbar_migrate::records::{Candidate, Committed, RecordStore, HEAD, ROW, SUMMARY_KEY};
use busbar_migrate::{LegacyPlane, LegacyReach, Moves};

use crate::root::migrate_records::{self, Keys, Store};

/// 2026-01-01T05:00:00Z: inside the day the 1.5.5 rows count in.
const NOW: u64 = 1_767_243_600;

/// That day's window start (UTC midnight), as 1.5.5 and 1.6.0 both compute it
/// (`budget_window("day", now)`).
const DAY: i64 = 1_767_225_600;

/// The day number of [`DAY`], the 1.5.5 metering bucket.
const DAY_NUMBER: &str = "20454";

/// The group the imported key belongs to, and its hard cap: 10 requests a day.
const GROUP: &str = "team";
const CAP: u64 = 10;

/// The group's day bucket, as 1.5.5 named it (v1.5.5 `crates/busbar/src/cost.rs:362`,
/// `group:<name>@<window>`); [`cost`]'s bucket is checked to be the same id.
const BUCKET: &str = "group:team@day";

/// What the 1.5.5 ledger holds for the bucket's current day: 9 admitted requests (8 billable, one
/// was refunded), and one lane's counts.
const REQUESTS: i64 = 9;
const BILLABLE: i64 = 8;
const LANE: &str = "lane-a";
const INPUT: i64 = 100;
const OUTPUT: i64 = 5;

/// The fresh journal node the boot allocates (`take_node`).
const NODE: u64 = 1;

/// The admitted plane's root term and the scope kind its grants are carried under.
const TERM: &str = "widget_lanes";
const KIND: &str = "widget_lane";

/// The classes the admitted plane declares for the 1.5.5 count columns, in column order.
const CLASSES: [&str; 4] = ["widgets", "gadgets", "widget_points", "gizmos"];

/// What the start stage admitted: one plane declaring the 1.5.5 count columns as its classes
/// (`D_LEGACY_CLASS`) and the scope kind a 1.5.5 grant is carried under.
fn admitted_plane() -> super::Declared {
    let columns =
        busbar_migrate::records::units::columns(&busbar_migrate::records::Units::default())
            .map(|(column, _)| column);
    let classes = columns
        .iter()
        .zip(CLASSES)
        .map(|(column, class)| ((*column).to_owned(), class.to_owned()))
        .collect();
    let moves = Moves {
        terms: vec![TERM.to_owned()],
        reach: Some(LegacyReach {
            term: TERM.to_owned(),
            kind: KIND.to_owned(),
            routed: Vec::new(),
        }),
        legacy: Some(LegacyPlane {
            term: TERM.to_owned(),
            classes,
        }),
        ..Moves::default()
    };
    (Vec::new(), moves)
}

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A scratch deployment directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "busbar-migrate-open-window-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }

    /// A stamped config.yaml beside the providers.yaml a deployment reads.
    fn config(&self) -> PathBuf {
        std::fs::write(self.0.join("providers.yaml"), "{}\n").expect("catalog");
        let path = self.0.join("config.yaml");
        std::fs::write(&path, "listen: 127.0.0.1:0\nstore: {module: memory}\n").expect("config");
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A runtime that drives the store while the records step blocks on the test thread.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn put(store: &Store, ns: NamespaceId, rows: &[(Vec<u8>, Vec<u8>)]) {
    let mut c = Candidate::default();
    for (key, value) in rows {
        c.put
            .push((ns, key.clone(), SecureVec::from(value.clone())));
    }
    assert_eq!(store.commit(c).unwrap(), Committed::Applied);
}

fn keyed() -> Keys {
    Keys {
        at_rest: Some(busbar_kernel::governance::at_rest::AtRestKeys::new(
            &[7u8; 32], None,
        )),
        seed: None,
    }
}

/// The 1.5.5 roles a legacy head states (the R0 tag its table's records held).
const ROLE_KEY: i64 = 1;
const ROLE_USAGE: i64 = 5;
const ROLE_METERING: i64 = 6;

/// One 1.5.5 table as a store's data step emits it: its head, then one `R0_ROW` per row.
struct Table {
    id: &'static str,
    role: i64,
    names: &'static [&'static str],
    pk: &'static [&'static str],
    rows: Vec<Vec<Cell<'static>>>,
}

/// The 1.5.5 SQLite ledger (store-sqlite v1.0.6 `keys`, `usage_windows`, `usage_metering`).
fn sqlite_1_5_5() -> Vec<Table> {
    vec![
        Table {
            id: "keys",
            role: ROLE_KEY,
            names: &[
                "id",
                "name",
                "key_group",
                "allowed_pools",
                "labels",
                "enabled",
                "generation_hash",
                "created_at",
                "updated_at",
                "expires_at",
                "deleted_at",
                "revision",
            ],
            pk: &["id"],
            rows: vec![vec![
                Cell::Text("vk_1"),
                Cell::Text("one"),
                Cell::Text(GROUP),
                Cell::Null,
                Cell::Text("{}"),
                Cell::Int(1),
                Cell::Text("gh1"),
                Cell::Int(1_700_000_000),
                Cell::Int(1_700_000_100),
                Cell::Null,
                Cell::Null,
                Cell::Int(7),
            ]],
        },
        Table {
            id: "usage_windows",
            role: ROLE_USAGE,
            names: &[
                "window_start",
                "bucket_id",
                "model",
                "requests",
                "billable_requests",
                "tokens_input",
                "tokens_output",
                "tokens_cache_read",
                "tokens_cache_write",
            ],
            pk: &["window_start", "bucket_id", "model"],
            rows: vec![
                // The model='' row is the read key's head (its request counts); a model row
                // carries that lane's counts.
                vec![
                    Cell::Int(DAY),
                    Cell::Text(BUCKET),
                    Cell::Text(""),
                    Cell::Int(REQUESTS),
                    Cell::Int(BILLABLE),
                    Cell::Int(0),
                    Cell::Int(0),
                    Cell::Int(0),
                    Cell::Int(0),
                ],
                vec![
                    Cell::Int(DAY),
                    Cell::Text(BUCKET),
                    Cell::Text(LANE),
                    Cell::Int(0),
                    Cell::Int(0),
                    Cell::Int(INPUT),
                    Cell::Int(OUTPUT),
                    Cell::Int(0),
                    Cell::Int(0),
                ],
            ],
        },
        Table {
            id: "usage_metering",
            role: ROLE_METERING,
            names: &[
                "bucket",
                "key_id",
                "provider",
                "model",
                "key_group_at_use",
                "pricing_version",
                "requests",
                "billable_requests",
                "tokens_input",
                "tokens_output",
                "tokens_cache_read",
                "tokens_cache_write",
            ],
            pk: &["bucket", "key_id", "provider", "model"],
            rows: vec![vec![
                Cell::Text(DAY_NUMBER),
                Cell::Text("vk_1"),
                Cell::Text("upstream-a"),
                Cell::Text(LANE),
                Cell::Text(GROUP),
                Cell::Text("v1"),
                Cell::Int(REQUESTS),
                Cell::Int(BILLABLE),
                Cell::Int(INPUT),
                Cell::Int(OUTPUT),
                Cell::Int(0),
                Cell::Int(0),
            ]],
        },
    ]
}

/// IMPORT as the store's data step leaves it: each table's head, its rows, and the SUMMARY of a
/// store with legacy rows (tags 1..=8, every row counted on tag 8, `R0_ROW`).
fn import_rows(tables: &[Table]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let mut n = 0i64;
    for table in tables {
        let mut head = vec![
            Cell::Text(table.id),
            Cell::Int(table.role),
            Cell::Int(i64::try_from(table.pk.len()).unwrap()),
        ];
        head.extend(table.names.iter().map(|name| Cell::Text(name)));
        out.push((
            cells::key(HEAD, &[Cell::Text(table.id)]),
            cells::value(&head),
        ));
        for row in &table.rows {
            let mut key = vec![Cell::Text(table.id)];
            for name in table.pk {
                let at = table.names.iter().position(|n| n == name).unwrap();
                key.push(row[at]);
            }
            let mut value = vec![Cell::Text(table.id)];
            value.extend(row.iter().copied());
            out.push((cells::key(ROW, &key), cells::value(&value)));
            n += 1;
        }
    }
    let mut summary = vec![Cell::Int(6), Cell::Int(7)];
    for tag in 1..=ROW {
        let rows = if tag == ROW { n } else { 0 };
        summary.extend([Cell::Int(rows), Cell::Int(rows), Cell::Int(0)]);
    }
    let digest = [0u8; 32];
    summary.extend([Cell::Int(0), Cell::Int(0), Cell::Blob(&digest)]);
    out.push((SUMMARY_KEY.to_vec(), cells::value(&summary)));
    out
}

/// The 1.6.0 cost scheme: group [`GROUP`] capped at [`CAP`] requests a day.
fn cost() -> CostBasis {
    let groups = BTreeMap::from([(
        GROUP.to_owned(),
        GroupCfg {
            limits: vec![LimitCfg {
                of: None,
                metric: LimitMetric::Requests,
                amount: CAP,
                per: Some(LimitWindow::Day),
                scope: None,
                on_exhaust: None,
                downgrade_to: None,
                on_exhaustion: None,
            }],
            ..GroupCfg::default()
        },
    )]);
    CostBasis::resolve_parts(None, 0, &groups)
}

/// One admission as a request makes it: on a durable store the lease is topped up first
/// (`RequestAllocation::prepare_fleet_caps`), then `try_admit` judges.
#[allow(clippy::result_large_err)] // test helper returning the governance refusal as-is
fn admit(
    rt: &tokio::runtime::Runtime,
    gov: &GovState,
    cost: &CostBasis,
    key: &VirtualKey,
    fleet: bool,
) -> Result<busbar_kernel::governance::AdmitGrant, LimitBlocked> {
    if fleet {
        rt.block_on(gov.prepare_fleet_caps(cost, key, "", NOW));
    }
    gov.try_admit(cost, key, "", NOW)
}

/// Import the 1.5.5 ledger, boot the node on the store, read, admit to the cap and past it.
fn imported_window_is_judged_cap_exact(fleet: bool) {
    super::remember_admitted(Ok(admitted_plane()));
    let rt = runtime();
    let core = rt.block_on(crate::root::real_store::core());
    let store = Store::new(Arc::clone(&core), rt.handle().clone());
    put(&store, IMPORT_NS, &import_rows(&sqlite_1_5_5()));
    let dir = Dir::new();
    let config = dir.config();
    let _report = migrate_records::run_blocking(&store, &keyed(), &config, true)
        .unwrap_or_else(|refused| panic!("the records step converts the 1.5.5 ledger: {refused}"))
        .expect("IMPORT held rows");

    let cost = cost();
    let window = budget_window("day", NOW);
    assert_eq!(
        Ok(window),
        u64::try_from(DAY),
        "the current day is the imported window"
    );
    assert!(
        cost.groups()
            .iter()
            .flat_map(|group| group.buckets.iter())
            .any(|bucket| bucket.bucket_id == BUCKET),
        "1.6.0 names the group's day bucket as 1.5.5 did ({BUCKET})"
    );

    // The one reader reads exactly what 1.5.5 held: nothing lost, nothing twice.
    let totals = rt
        .block_on(busbar_kernel::governance::batch::bucket_totals(
            &core, BUCKET, window,
        ))
        .expect("the imported bucket-window reads");
    assert_eq!(
        Ok(totals.plain.requests),
        u64::try_from(REQUESTS),
        "the imported requests, once (the metering row adds none)"
    );
    assert_eq!(
        Ok(totals.plain.billable_requests),
        u64::try_from(BILLABLE),
        "the imported billable requests, once"
    );
    let units = |class: &str| -> i128 {
        totals
            .plain
            .lanes
            .iter()
            .map(|lane| lane.tier(class) / 10i128.pow(lane.scale))
            .sum()
    };
    assert_eq!(
        units(CLASSES[0]),
        i128::from(INPUT),
        "the lane's input count"
    );
    assert_eq!(
        units(CLASSES[1]),
        i128::from(OUTPUT),
        "the lane's output count"
    );
    assert!(totals.deficits.is_empty(), "{:?}", totals.deficits);

    // The node boots on the imported store.
    let gov = rt
        .block_on(GovState::new_with_core(Arc::clone(&core), None, None))
        .expect("governance opens over the imported store");
    if fleet {
        gov.enable_fleet_caps();
    }
    let _reads = rt
        .block_on(gov.hydrate_node_budgets(&cost, NODE, NOW))
        .unwrap_or_else(|refused| panic!("the node boots on the imported store: {refused}"));
    let key = rt
        .block_on(gov.all_keys_async())
        .expect("the imported keys list")
        .into_iter()
        .find(|key| key.id == "vk_1")
        .expect("the 1.5.5 key is imported");
    assert_eq!(key.group.as_deref(), Some(GROUP), "the key keeps its group");

    // The request that fits the remainder (the 10th of the day) is admitted.
    let tenth = admit(&rt, &gov, &cost, &key, fleet);
    assert!(
        tenth.is_ok(),
        "9 of {CAP} imported: the 10th request fits the cap (an imported count read twice \
         refuses it): {:?}",
        tenth.err()
    );
    // The next would exceed the cap: refused on the requests limit, as 1.5.5 refused it.
    let eleventh = admit(&rt, &gov, &cost, &key, fleet);
    match eleventh {
        Err(LimitBlocked::Limit {
            metric: "requests",
            window: Some("day"),
            ..
        }) => {}
        Err(other) => panic!("the 11th request is refused on the requests cap, not {other:?}"),
        Ok(_) => panic!(
            "the 11th request was admitted past the {CAP}-a-day cap: the imported 9 were not \
             what admission judged (an imported count lost)"
        ),
    }
}

/// MONEY (freeze claim i1): one node's own cap check judges the imported open window exactly.
#[test]
fn an_imported_1_5_5_open_window_is_judged_cap_exact_by_the_node() {
    imported_window_is_judged_cap_exact(false);
}

/// MONEY (freeze claim i1): with fleet-exact hard caps on (every durable store), the fleet ledger
/// grants only the imported window's remainder: the 10th is admitted, the 11th refused.
#[test]
fn an_imported_1_5_5_open_window_is_judged_cap_exact_with_fleet_caps() {
    imported_window_is_judged_cap_exact(true);
}
