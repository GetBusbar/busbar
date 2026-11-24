// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE UPGRADE READS THE ADMITTED PLANES (BREAKING-RELEASE, money). A 1.5.5 rate card and a 1.5.5
//! ledger convert once, by the earlier names the plane that served the 1.5.5 lanes declares for its
//! classes (`D_LEGACY_CLASS`). That plane may arrive linked or dropped into `plugins/`: the
//! migration takes the names from the images the start stage admitted and published
//! (`boot::images::publish_start` records them, [`super::remember_admitted`]), never from the linked
//! images alone. With no admitted plane declaring the names the 1.5.5 data uses, the upgrade refuses
//! naming them: a count or a price is never carried under a class core picked, and never dropped.
//!
//! Each case records the declarations its start stage would have admitted: a plane no build links
//! (`widget_lanes`, made-up classes), or no plane at all.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use busbar_contract::persistence::cells::{self, table, Cell, IMPORT_NS};
use busbar_contract::persistence::NamespaceId;
use busbar_contract::secure::SecureVec;
use busbar_contract::yaml::{self, Value, ValueExt};
use busbar_migrate::records::{Candidate, Committed, RecordStore, Units};
use busbar_migrate::{LegacyPlane, LegacyReach, Moves};

use crate::root::migrate_records::{self, Keys, Store};

/// The admitted plane's root term: no build links a plane by it.
const TERM: &str = "widget_lanes";

/// The scope kind the admitted plane checks a grant under (a 1.5.5 grant is carried under it).
const KIND: &str = "widget_lane";

/// The 1.5.5 rate card field names, in `busbar_contract::test_units::RESERVED_UNITS` position order.
/// 1.6.0 core reads none of them (a rate card entry is `units` only), so the test states them.
fn rate_fields() -> [&'static str; 4] {
    [
        "input_utok",
        "output_utok",
        "cache_read_utok",
        "cache_write_utok",
    ]
}

/// The 1.5.5 count columns, by the migrator's own list.
fn count_columns() -> [&'static str; 4] {
    busbar_migrate::records::units::columns(&Units::default()).map(|(column, _)| column)
}

/// The classes the admitted plane declares for the 1.5.5 names at each position.
const CLASSES: [&str; 4] = ["widgets", "gadgets", "widget_points", "gizmos"];

/// What the start stage admitted: one plane, not linked, declaring the 1.5.5 rate card fields and
/// count columns as its classes, and the scope kind a 1.5.5 grant is carried under (its reach:
/// the records step converts a 1.5.5 key row's grant under it, and refuses without one).
fn admitted_widget_plane() -> super::Declared {
    let mut classes = Vec::new();
    for names in [rate_fields(), count_columns()] {
        for (name, class) in names.iter().zip(CLASSES) {
            classes.push(((*name).to_owned(), class.to_owned()));
        }
    }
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

/// What the start stage admitted: no plane declaring any earlier name.
fn admitted_nothing() -> super::Declared {
    (Vec::new(), Moves::default())
}

static NEXT: AtomicU64 = AtomicU64::new(0);

/// A scratch deployment directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!(
            "busbar-migrate-admitted-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }

    /// config.yaml with `text`, beside the providers.yaml a 1.5.5 deployment reads.
    fn config(&self, text: &str) -> PathBuf {
        std::fs::write(self.0.join("providers.yaml"), "{}\n").expect("catalog");
        let path = self.0.join("config.yaml");
        std::fs::write(&path, text).expect("config.yaml");
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A 1.5.5 deployment that prices one lane by its rate card's four fields. Every tier is stated: the
/// admitted plane qualifies no field by protocol, so an omitted one refuses (RULING (c), C1).
fn priced_1_5_5() -> String {
    let [input, output, read, write] = rate_fields();
    format!(
        "listen: 127.0.0.1:0\nstore: {{module: memory}}\nrate_card:\n  lane-a:\n    \
         {input}: 2000\n    {output}: 8000\n    {read}: 500\n    {write}: 2500\n"
    )
}

/// The boot's strict parse as the seam's tests stand it in: it accepts, and names no listener.
fn accept(_: &str) -> Result<Vec<String>, String> {
    Ok(Vec::new())
}

fn at<'v>(doc: &'v Value, path: &[&str]) -> Option<&'v Value> {
    path.iter().try_fold(doc, |value, key| value.get(*key))
}

/// MONEY: the 1.5.5 rate card moves into the block of the plane the start stage ADMITTED, each
/// field priced under the class that plane declares for it, at the same figure. A migrator that
/// reads only the linked images plans it under another plane's names, or leaves it at the root.
#[test]
fn a_1_5_5_rate_card_converts_by_the_admitted_planes_declared_names() {
    super::remember_admitted(Ok(admitted_widget_plane()));
    let dir = Dir::new();
    let config = dir.config(&priced_1_5_5());
    let plan = super::step1(&config, false, false, &accept)
        .unwrap_or_else(|refused| panic!("the 1.5.5 config upgrades: {refused}"))
        .expect("an unstamped config is planned");
    let text = plan.planned();
    let doc: Value = yaml::from_str(text).expect("the planned document parses");
    assert!(
        doc.get("rate_card").is_none(),
        "the card left the root:\n{text}"
    );
    let lane = at(&doc, &[TERM, "rate_card", "lane-a"]).unwrap_or_else(|| {
        panic!(
            "the card moved into the admitted plane's block `{TERM}` (the migration read a plane \
             that was not admitted):\n{text}"
        )
    });
    let unit = |class: &str| {
        at(lane, &["units", class])
            .and_then(ValueExt::as_u64)
            .unwrap_or_else(|| panic!("`units.{class}` priced:\n{text}"))
    };
    assert_eq!(unit(CLASSES[0]), 2000);
    assert_eq!(unit(CLASSES[1]), 8000);
    for field in rate_fields() {
        assert!(
            lane.get(field).is_none(),
            "`{field}` is not carried raw:\n{text}"
        );
    }
}

/// MONEY: no admitted plane declares the earlier names the 1.5.5 rate card prices by: the upgrade
/// refuses naming them, and writes nothing. Never planned under classes core holds, never dropped.
#[test]
fn a_1_5_5_rate_card_with_no_admitted_plane_declaring_its_names_is_refused() {
    super::remember_admitted(Ok(admitted_nothing()));
    let dir = Dir::new();
    let source = priced_1_5_5();
    let config = dir.config(&source);
    let refused = match super::step1(&config, false, false, &accept) {
        Err(refused) => refused,
        Ok(plan) => panic!(
            "planned although no admitted plane declares the 1.5.5 names (the migration read a \
             plane that was not admitted):\n{}",
            plan.map(|plan| plan.planned().to_owned())
                .unwrap_or_default()
        ),
    };
    assert!(refused.starts_with("CONFIG: "), "{refused}");
    let [input, output, ..] = rate_fields();
    assert!(
        refused.contains(input) && refused.contains(output),
        "the earlier names are named: {refused}"
    );
    assert!(refused.contains("D_LEGACY_CLASS"), "{refused}");
    assert_eq!(std::fs::read_to_string(&config).unwrap(), source);
    assert_eq!(
        std::fs::read_dir(&dir.0).unwrap().count(),
        2,
        "nothing written beside config.yaml and providers.yaml"
    );
}

// ---- the 1.5.5 ledger (MIGRATE-ON-BOOT r42 §3 4a) ----

/// A runtime that drives the store while the step blocks on the test thread.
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

fn all(store: &Store, ns: NamespaceId) -> Vec<(Vec<u8>, Vec<u8>)> {
    store
        .scan(ns, None, 4096)
        .unwrap()
        .rows
        .into_iter()
        .map(|(k, v)| (k, v.to_vec()))
        .collect()
}

const BUCKET: &str = "1767225600";

fn key_row() -> (Vec<u8>, Vec<u8>) {
    (
        cells::key(table::KEY, &[Cell::Text("vk_1")]),
        cells::value(&[
            Cell::Text("vk_1"),
            Cell::Text("growth"),
            Cell::Text("team"),
            Cell::Null,
            Cell::Text("{}"),
            Cell::Int(1),
            Cell::Text("gh1"),
            Cell::Int(1_700_000_000),
            Cell::Int(1_700_000_100),
            Cell::Null,
            Cell::Null,
            Cell::Int(7),
        ]),
    )
}

/// A 1.5.5 metering row of the fixed layout: requests 3 (3 billable), then its four count columns
/// (100, 5, 0, 0 whole units).
fn metering_row() -> (Vec<u8>, Vec<u8>) {
    let key = [
        Cell::Text(BUCKET),
        Cell::Text("vk_1"),
        Cell::Text("upstream-a"),
        Cell::Text("lane-a"),
    ];
    let mut value = key.to_vec();
    value.extend([
        Cell::Text("team"),
        Cell::Text("p1"),
        Cell::Int(3),
        Cell::Int(3),
        Cell::Int(100),
        Cell::Int(5),
        Cell::Int(0),
        Cell::Int(0),
    ]);
    (cells::key(table::METERING, &key), cells::value(&value))
}

/// IMPORT as a store's data step leaves it: `rows` (one record each) and a SUMMARY that closes over
/// them.
fn with_summary(rows: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<(Vec<u8>, Vec<u8>)> {
    let last = usize::from(table::LAST);
    let mut counts = vec![[0i64; 2]; last + 1];
    for (key, _) in &rows {
        let tag = usize::from(cells::tag_of(key).unwrap());
        counts[tag][0] += 1;
        counts[tag][1] += 1;
    }
    let digest = [0xab; 32];
    let mut summary = vec![Cell::Int(6), Cell::Int(7)];
    for count in counts.iter().skip(1) {
        summary.extend([Cell::Int(count[0]), Cell::Int(count[1]), Cell::Int(0)]);
    }
    summary.extend([Cell::Int(0), Cell::Int(0), Cell::Blob(&digest)]);
    let mut out = rows;
    out.push((cells::key(table::SUMMARY, &[]), cells::value(&summary)));
    out
}

fn keyed() -> Keys {
    Keys {
        at_rest: Some(busbar_kernel::governance::at_rest::AtRestKeys::new(
            &[7u8; 32], None,
        )),
        seed: None,
    }
}

/// The namespace the kernel's encoder writes native metering rows under.
fn metering_namespace() -> NamespaceId {
    let probe = busbar_contract::records::MeteringRow {
        pricing: None,
        scale: busbar_contract::count::COUNT_SCALE,
        key_id: "vk_1".to_owned(),
        lane: "lane-a".to_owned(),
        provider: "upstream-a".to_owned(),
        requests: 0,
        billable_requests: 0,
        key_group_at_use: String::new(),
        pricing_version: String::new(),
        priced_from_ms: 0,
        usage_units: std::collections::BTreeMap::new(),
    };
    let rows = busbar_kernel::persistence::import_target::records::ledger::migration_metering(
        1_767_225_600,
        &probe,
    )
    .expect("the encoder takes the probe row");
    NamespaceId(rows[0].0.namespace)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// MONEY: a 1.5.5 metering row's count columns land under the classes the start stage's ADMITTED
/// plane declares for them, in the native row. A migrator that reads only the linked images writes
/// them under another plane's classes, or under classes core holds.
#[test]
fn a_1_5_5_metering_row_converts_by_the_admitted_planes_declared_names() {
    super::remember_admitted(Ok(admitted_widget_plane()));
    let rt = runtime();
    let store = Store::new(
        rt.block_on(crate::root::real_store::core()),
        rt.handle().clone(),
    );
    put(
        &store,
        IMPORT_NS,
        &with_summary(vec![key_row(), metering_row()]),
    );
    let dir = Dir::new();
    let config = dir.config("listen: 127.0.0.1:0\nstore: {module: memory}\n");
    let report = migrate_records::run_blocking(&store, &keyed(), &config, true)
        .unwrap_or_else(|refused| panic!("the records step converts: {refused}"))
        .expect("IMPORT held rows");
    assert_eq!(report.rows[usize::from(table::METERING)], 1);
    assert!(all(&store, IMPORT_NS).is_empty(), "IMPORT is consumed");
    let native = all(&store, metering_namespace());
    for class in &CLASSES[..2] {
        assert!(
            native
                .iter()
                .any(|(_, value)| contains(value, class.as_bytes())),
            "the native metering row carries `{class}`, the admitted plane's class (the migration \
             read a plane that was not admitted)"
        );
    }
}

/// MONEY: no admitted plane declares a class for the 1.5.5 count columns a stored row counts in:
/// the records step refuses naming the columns before anything is written, and IMPORT is
/// untouched. Never converted under classes core holds, never dropped.
#[test]
fn a_1_5_5_metering_row_with_no_admitted_plane_declaring_its_columns_is_refused() {
    super::remember_admitted(Ok(admitted_nothing()));
    let rt = runtime();
    let store = Store::new(
        rt.block_on(crate::root::real_store::core()),
        rt.handle().clone(),
    );
    put(
        &store,
        IMPORT_NS,
        &with_summary(vec![key_row(), metering_row()]),
    );
    let before = all(&store, IMPORT_NS);
    let dir = Dir::new();
    let config = dir.config("listen: 127.0.0.1:0\nstore: {module: memory}\n");
    let refused = match migrate_records::run_blocking(&store, &keyed(), &config, true) {
        Err(refused) => refused,
        Ok(_) => panic!(
            "converted although no admitted plane declares the 1.5.5 count columns (the migration \
             read a plane that was not admitted)"
        ),
    };
    assert!(refused.starts_with("CONFIG: "), "{refused}");
    let [first, second, ..] = count_columns();
    assert!(
        refused.contains(first) && refused.contains(second),
        "the columns that hold counts are named: {refused}"
    );
    assert!(refused.contains("D_LEGACY_CLASS"), "{refused}");
    assert_eq!(all(&store, IMPORT_NS), before, "IMPORT is untouched");
}
