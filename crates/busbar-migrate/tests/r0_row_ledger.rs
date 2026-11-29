// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! X08-R0READ (ARCH-X08, NEEDS 358; OP-S1..S4, money): a 1.5.5 ledger reaches core migrate as the
//! store lines now emit it, legacy rows (`R0_ROW`) under their table heads (`R0_HEAD`), raw: no clamp,
//! no grouping. Each backend's own table shapes (sqlite `keys`/`usage_windows`/`usage_metering`;
//! mysql `api_keys`/`usage_windows`/`usage_metering`; postgres `keys`/`usage_ledger`/`usage_metering`/
//! `usage_windows`) are fed as fixture streams, and core must read every one to the same keys, the
//! same budget windows and the same exact spend per key: what 1.5.5's own read returned (negative
//! counts clamped to zero, a window's rows folded into one read key). Four refusals stop the step
//! naming the table id and write nothing.

use std::cell::RefCell;
use std::collections::BTreeMap;

use busbar_contract::persistence::cells::{self, Cell, IMPORT_NS};
use busbar_contract::persistence::NamespaceId;
use busbar_contract::secure::SecureVec;
use busbar_migrate::records::units::LegacyColumns;
use busbar_migrate::records::{
    self, Candidate, Committed, Native, Page, RecordStore, Report, StoreFail, HEAD,
    MAX_WHOLE_UNITS, ROW, SUMMARY_KEY,
};

/// An IMPORT namespace in memory that applies a candidate only when its exact predicates hold, and
/// refuses a native record written twice at one address (the native store's absent predicate).
#[derive(Default)]
struct Import {
    rows: RefCell<BTreeMap<Vec<u8>, Vec<u8>>>,
    written: RefCell<Vec<Native>>,
}

/// The native address a record lands at (one usage record per read key, one metering record per
/// row, one key record per id).
fn address(native: &Native) -> String {
    match native {
        Native::Key(key) => format!("key/{}", key.id),
        Native::Usage(cell) => format!("usage/{}/{}", cell.bucket, cell.window_start),
        Native::Metering(row) => format!(
            "meter/{}/{}/{}/{}",
            row.bucket, row.key_id, row.provider, row.lane
        ),
        other => format!("{other:?}"),
    }
}

impl RecordStore for Import {
    fn scan(&self, ns: NamespaceId, after: Option<&[u8]>, limit: u32) -> Result<Page, StoreFail> {
        assert_eq!(ns.0, IMPORT_NS.0);
        let rows = self.rows.borrow();
        let mut rest = rows
            .iter()
            .filter(|(k, _)| after.is_none_or(|a| k.as_slice() > a));
        let page: Vec<_> = rest
            .by_ref()
            .take(limit as usize)
            .map(|(k, v)| (k.clone(), SecureVec::from(v.clone())))
            .collect();
        let next = match (page.last(), rest.next()) {
            (Some((last, _)), Some(_)) => Some(last.clone()),
            _ => None,
        };
        Ok(Page { rows: page, next })
    }

    fn read(&self, _: NamespaceId, key: &[u8]) -> Result<Option<SecureVec>, StoreFail> {
        Ok(self
            .rows
            .borrow()
            .get(key)
            .map(|v| SecureVec::from(v.clone())))
    }

    fn commit(&self, c: Candidate) -> Result<Committed, StoreFail> {
        let mut rows = self.rows.borrow_mut();
        if !c
            .exact
            .iter()
            .all(|(_, k, v)| rows.get(k).map(Vec::as_slice) == Some(&v[..]))
        {
            return Ok(Committed::Conflict);
        }
        let mut written = self.written.borrow_mut();
        let mut taken: Vec<String> = written.iter().map(address).collect();
        for native in &c.records {
            let at = address(native);
            if taken.contains(&at) {
                return Ok(Committed::Conflict);
            }
            taken.push(at);
        }
        for (_, k) in &c.delete {
            rows.remove(k);
        }
        for (_, k, v) in &c.put {
            rows.insert(k.clone(), v.to_vec());
        }
        written.extend(c.records);
        Ok(Committed::Applied)
    }

    fn register(&self) -> Result<(), StoreFail> {
        Ok(())
    }
}

/// The 1.5.5 roles a head states (the retired R0 tag its table's records held).
const KEY: i64 = 1;
const USAGE: i64 = 5;
const METERING: i64 = 6;

/// One legacy table as a store emits it: its head, then one `R0_ROW` per row (key = the table id and
/// the primary-key cells, value = the table id and every column as stored).
struct Table {
    id: &'static str,
    role: i64,
    names: &'static [&'static str],
    pk: &'static [&'static str],
    rows: Vec<Vec<Cell<'static>>>,
}

fn int(v: i64) -> Cell<'static> {
    Cell::Int(v)
}

fn text(v: &'static str) -> Cell<'static> {
    Cell::Text(v)
}

/// The largest 1.5.5 whole-unit count 1.6.0 stores.
fn max_whole() -> i64 {
    i64::try_from(MAX_WHOLE_UNITS).unwrap()
}

/// The SUMMARY a store writes with legacy rows: tags 1..=8, every count on tag 8 (`R0_ROW`).
fn summary(legacy_rows: i64) -> Vec<u8> {
    let mut out = vec![int(6), int(7)];
    for tag in 1..=ROW {
        let n = if tag == ROW { legacy_rows } else { 0 };
        out.extend([int(n), int(n), int(0)]);
    }
    let digest = [0u8; 32];
    out.extend([int(0), int(0), Cell::Blob(&digest)]);
    cells::value(&out)
}

fn import(tables: &[Table]) -> Import {
    let store = Import::default();
    {
        let mut rows = store.rows.borrow_mut();
        let mut n = 0i64;
        for table in tables {
            let mut head = vec![
                text(table.id),
                int(table.role),
                int(i64::try_from(table.pk.len()).unwrap()),
            ];
            head.extend(table.names.iter().map(|name| text(name)));
            rows.insert(cells::key(HEAD, &[text(table.id)]), cells::value(&head));
            for row in &table.rows {
                let mut key = vec![text(table.id)];
                for name in table.pk {
                    let at = table.names.iter().position(|n| n == name).unwrap();
                    key.push(row[at]);
                }
                let mut value = vec![text(table.id)];
                value.extend(row.iter().copied());
                rows.insert(cells::key(ROW, &key), cells::value(&value));
                n += 1;
            }
        }
        rows.insert(SUMMARY_KEY.to_vec(), summary(n));
    }
    store
}

const STAMPED: records::Inputs<'static> = records::Inputs {
    seal: None,
    self_id: None,
    self_provider: None,
    stamped: true,
    // The scope kind the plane declaring the 1.5.5 names states (test data, as the boot hands it in).
    grant_kind: Some("pool"),
};

/// The plane's `D_LEGACY_CLASS` map for the 1.5.5 count columns it owned.
const CLASSES: [(&str, &str); 4] = [
    ("tokens_input", "input"),
    ("tokens_output", "output"),
    ("tokens_cache_read", "cache_read"),
    ("tokens_cache_write", "cache_write"),
];

fn migrate(store: &Import) -> Result<Report, records::Refusal> {
    let legacy = LegacyColumns {
        term: "xyz",
        columns: &CLASSES,
    };
    records::run_with(store, &STAMPED, Some(&legacy)).map(|report| report.expect("converted"))
}

const W1: i64 = 1_700_000_040;
const W2: i64 = 1_700_000_100;
const W3: i64 = 1_700_000_160;

// ---- the three backends' 1.5.5 shapes, holding one ledger ----

const SQLITE_KEYS: &[&str] = &[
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
];

fn sqlite() -> Vec<Table> {
    vec![
        Table {
            id: "keys",
            role: KEY,
            names: SQLITE_KEYS,
            pk: &["id"],
            rows: vec![
                vec![
                    text("vk_a"),
                    text("alpha"),
                    text("g1"),
                    text("[\"fast\"]"),
                    text("{\"team\":\"x\"}"),
                    int(1),
                    text("h_a"),
                    int(1_700_000_000),
                    int(1_700_000_100),
                    Cell::Null,
                    Cell::Null,
                    int(7),
                ],
                vec![
                    text("vk_b"),
                    text("beta"),
                    Cell::Null,
                    Cell::Null,
                    text("{}"),
                    int(0),
                    text("h_b"),
                    int(1_700_000_200),
                    int(1_700_000_300),
                    int(1_800_000_000),
                    int(1_700_000_400),
                    int(-1),
                ],
            ],
        },
        Table {
            id: "usage_windows",
            role: USAGE,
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
                // The model='' row is the read key's head; model rows carry tokens only.
                vec![
                    int(W1),
                    text("vk_a"),
                    text(""),
                    int(5),
                    int(4),
                    int(0),
                    int(0),
                    int(0),
                    int(0),
                ],
                vec![
                    int(W1),
                    text("vk_a"),
                    text("claude"),
                    int(0),
                    int(0),
                    int(7),
                    int(8),
                    int(0),
                    int(1),
                ],
                vec![
                    int(W1),
                    text("vk_a"),
                    text("gpt"),
                    int(0),
                    int(0),
                    int(100),
                    int(20),
                    int(3),
                    int(0),
                ],
                // No head row: a headless read key; a negative count reads as 0.
                vec![
                    int(W2),
                    text("g1"),
                    text("gpt"),
                    int(0),
                    int(0),
                    int(-5),
                    int(10),
                    int(0),
                    int(0),
                ],
                vec![
                    int(W3),
                    text("vk_b"),
                    text(""),
                    int(-3),
                    int(2),
                    int(0),
                    int(0),
                    int(0),
                    int(0),
                ],
            ],
        },
        Table {
            id: "usage_metering",
            role: METERING,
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
            rows: vec![
                vec![
                    text("20400"),
                    text("vk_a"),
                    text("openai"),
                    text("gpt"),
                    text("g1"),
                    text("v3"),
                    int(3),
                    int(3),
                    int(1_250_000),
                    int(2_000),
                    int(0),
                    int(0),
                ],
                vec![
                    text("20400"),
                    text("vk_a"),
                    text("anthropic"),
                    text("claude"),
                    text("g1"),
                    text("v3"),
                    int(1),
                    int(1),
                    int(7),
                    int(8),
                    int(-4),
                    int(1),
                ],
                vec![
                    text("20401"),
                    text("vk_b"),
                    text("openai"),
                    text("gpt"),
                    text(""),
                    text("v3"),
                    int(2),
                    int(0),
                    int(10),
                    int(max_whole()),
                    int(0),
                    int(0),
                ],
            ],
        },
    ]
}

fn mysql() -> Vec<Table> {
    vec![
        Table {
            id: "api_keys",
            role: KEY,
            names: SQLITE_KEYS,
            pk: &["id"],
            rows: vec![
                vec![
                    text("vk_a"),
                    text("alpha"),
                    text("g1"),
                    text("[\"fast\"]"),
                    text("{\"team\": \"x\"}"),
                    int(1),
                    text("h_a"),
                    int(1_700_000_000),
                    int(1_700_000_100),
                    Cell::Null,
                    Cell::Null,
                    int(7),
                ],
                // mysql keeps "no group" as '' (NOT NULL); 1.5.5's read returned none.
                vec![
                    text("vk_b"),
                    text("beta"),
                    text(""),
                    Cell::Null,
                    text("{}"),
                    int(0),
                    text("h_b"),
                    int(1_700_000_200),
                    int(1_700_000_300),
                    int(1_800_000_000),
                    int(1_700_000_400),
                    int(0),
                ],
            ],
        },
        Table {
            id: "usage_windows",
            role: USAGE,
            names: &[
                "window_start",
                "bucket_scope",
                "bucket_id",
                "model",
                "requests",
                "billable_requests",
                "tokens_input",
                "tokens_output",
                "tokens_cache_read",
                "tokens_cache_write",
            ],
            pk: &["window_start", "bucket_scope", "bucket_id", "model"],
            rows: vec![
                // Every row a model row; 1.5.5's read summed the requests of the read key's rows.
                vec![
                    int(W1),
                    text("key"),
                    text("vk_a"),
                    text("claude"),
                    int(2),
                    int(2),
                    int(7),
                    int(8),
                    int(0),
                    int(1),
                ],
                vec![
                    int(W1),
                    text("key"),
                    text("vk_a"),
                    text("gpt"),
                    int(3),
                    int(2),
                    int(100),
                    int(20),
                    int(3),
                    int(0),
                ],
                vec![
                    int(W2),
                    text("group"),
                    text("g1"),
                    text("gpt"),
                    int(0),
                    int(0),
                    int(0),
                    int(10),
                    int(0),
                    int(0),
                ],
                vec![
                    int(W3),
                    text("key"),
                    text("vk_b"),
                    text(""),
                    int(0),
                    int(2),
                    int(0),
                    int(0),
                    int(0),
                    int(0),
                ],
            ],
        },
        Table {
            id: "usage_metering",
            role: METERING,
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
            pk: &["key_id", "bucket", "model", "provider"],
            rows: vec![
                // CHAR(10): the day bucket zero-padded.
                vec![
                    text("0000020400"),
                    text("vk_a"),
                    text("openai"),
                    text("gpt"),
                    text("g1"),
                    text("v3"),
                    int(3),
                    int(3),
                    int(1_250_000),
                    int(2_000),
                    int(0),
                    int(0),
                ],
                vec![
                    text("0000020400"),
                    text("vk_a"),
                    text("anthropic"),
                    text("claude"),
                    text("g1"),
                    text("v3"),
                    int(1),
                    int(1),
                    int(7),
                    int(8),
                    int(0),
                    int(1),
                ],
                vec![
                    text("0000020401"),
                    text("vk_b"),
                    text("openai"),
                    text("gpt"),
                    text(""),
                    text("v3"),
                    int(2),
                    int(0),
                    int(10),
                    int(max_whole()),
                    int(0),
                    int(0),
                ],
            ],
        },
    ]
}

fn postgres() -> Vec<Table> {
    vec![
        Table {
            id: "keys",
            role: KEY,
            // No updated_at (1.5.5 postgres kept none); enabled is BOOLEAN, copied as its text.
            names: &[
                "id",
                "generation_hash",
                "name",
                "allowed_pools",
                "enabled",
                "created_at",
                "key_group",
                "labels",
                "expires_at",
                "deleted_at",
                "revision",
            ],
            pk: &["id"],
            rows: vec![
                vec![
                    text("vk_a"),
                    text("h_a"),
                    text("alpha"),
                    text("[\"fast\"]"),
                    text("true"),
                    int(1_700_000_000),
                    text("g1"),
                    text("{\"team\":\"x\"}"),
                    Cell::Null,
                    Cell::Null,
                    int(7),
                ],
                vec![
                    text("vk_b"),
                    text("h_b"),
                    text("beta"),
                    Cell::Null,
                    text("false"),
                    int(1_700_000_200),
                    Cell::Null,
                    text("{}"),
                    int(1_800_000_000),
                    int(1_700_000_400),
                    int(-1),
                ],
            ],
        },
        Table {
            id: "usage_ledger",
            role: USAGE,
            names: &[
                "bucket_id",
                "window_start",
                "model",
                "tokens_input",
                "tokens_output",
                "tokens_cache_read",
                "tokens_cache_write",
            ],
            pk: &["bucket_id", "window_start", "model"],
            rows: vec![
                vec![
                    text("vk_a"),
                    int(W1),
                    text("claude"),
                    int(7),
                    int(8),
                    int(0),
                    int(1),
                ],
                vec![
                    text("vk_a"),
                    int(W1),
                    text("gpt"),
                    int(100),
                    int(20),
                    int(3),
                    int(0),
                ],
                vec![
                    text("g1"),
                    int(W2),
                    text("gpt"),
                    int(-5),
                    int(10),
                    int(0),
                    int(0),
                ],
            ],
        },
        Table {
            id: "usage_metering",
            role: METERING,
            names: &[
                "key_id",
                "bucket",
                "model",
                "provider",
                "tokens_input",
                "tokens_output",
                "tokens_cache_read",
                "tokens_cache_write",
                "requests",
                "billable_requests",
                "key_group_at_use",
                "pricing_version",
            ],
            pk: &["key_id", "bucket", "model", "provider"],
            rows: vec![
                vec![
                    text("vk_a"),
                    int(20400),
                    text("gpt"),
                    text("openai"),
                    int(1_250_000),
                    int(2_000),
                    int(0),
                    int(0),
                    int(3),
                    int(3),
                    text("g1"),
                    text("v3"),
                ],
                vec![
                    text("vk_a"),
                    int(20400),
                    text("claude"),
                    text("anthropic"),
                    int(7),
                    int(8),
                    int(-4),
                    int(1),
                    int(1),
                    int(1),
                    text("g1"),
                    text("v3"),
                ],
                vec![
                    text("vk_b"),
                    int(20401),
                    text("gpt"),
                    text("openai"),
                    int(10),
                    int(max_whole()),
                    int(0),
                    int(0),
                    int(2),
                    int(0),
                    text(""),
                    text("v3"),
                ],
            ],
        },
        Table {
            id: "usage_windows",
            role: USAGE,
            names: &["bucket_id", "window_start", "requests", "billable_requests"],
            pk: &["bucket_id", "window_start"],
            rows: vec![
                vec![text("vk_a"), int(W1), int(5), int(4)],
                vec![text("vk_b"), int(W3), int(-3), int(2)],
            ],
        },
    ]
}

// ---- what every backend must migrate to ----

fn s6(n: u64) -> u64 {
    n * 1_000_000
}

fn classes(of: &[(&str, u64)]) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = of
        .iter()
        .map(|(class, n)| ((*class).to_owned(), *n))
        .collect();
    out.sort();
    out
}

fn sorted(mut of: Vec<(String, u64)>) -> Vec<(String, u64)> {
    of.sort();
    of
}

/// One migrated ledger, checked: every key, every budget window, the exact spend per key.
fn assert_ledger(backend: &str, store: &Import, report: &Report, rows: u64) {
    let written = store.written.borrow();
    assert!(
        store.rows.borrow().is_empty(),
        "{backend}: every legacy row, head and SUMMARY consumed"
    );
    assert_eq!(
        report.legacy_rows, rows,
        "{backend}: every legacy row converted"
    );
    assert_eq!(
        report.headless_cells, 1,
        "{backend}: one read key had no head"
    );

    // Every key.
    let keys: BTreeMap<&str, _> = written
        .iter()
        .filter_map(|n| match n {
            Native::Key(key) => Some((key.id.as_str(), key)),
            _ => None,
        })
        .collect();
    assert_eq!(keys.len(), 2, "{backend}: two keys");
    let a = keys["vk_a"];
    assert_eq!(a.name, "alpha", "{backend}");
    assert_eq!(a.group.as_deref(), Some("g1"), "{backend}");
    let pools: Option<Vec<(String, String)>> = a.allowed_scopes.as_ref().map(|s| {
        s.iter()
            .map(|s| (s.kind.clone(), s.value.clone()))
            .collect()
    });
    assert_eq!(
        pools,
        Some(vec![("pool".to_owned(), "fast".to_owned())]),
        "{backend}"
    );
    assert_eq!(
        a.labels.get("team").map(String::as_str),
        Some("x"),
        "{backend}"
    );
    assert!(a.enabled, "{backend}");
    assert_eq!(a.generation_hash, "h_a", "{backend}");
    assert_eq!(a.created_at, 1_700_000_000, "{backend}");
    assert_eq!((a.expires_at, a.deleted_at), (None, None), "{backend}");
    assert_eq!(a.revision, 7, "{backend}");
    let b = keys["vk_b"];
    assert_eq!(b.name, "beta", "{backend}");
    assert_eq!(
        b.group, None,
        "{backend}: no group, whatever the backend stored"
    );
    // Deny by default (ARCH-DECISIONS §7): a 1.5.5 key with no allowed_pools keeps every pool, written.
    assert_eq!(
        b.allowed_scopes,
        Some(vec![busbar_contract::records::ScopeRef::of("pool", "*")]),
        "{backend}: all pools stays all pools"
    );
    assert!(b.labels.is_empty(), "{backend}");
    assert!(!b.enabled, "{backend}");
    assert_eq!(b.created_at, 1_700_000_200, "{backend}");
    assert_eq!(b.expires_at, Some(1_800_000_000), "{backend}");
    assert_eq!(b.deleted_at, Some(1_700_000_400), "{backend}");
    assert_eq!(b.revision, 0, "{backend}: a negative revision reads as 0");

    // Every budget window: one record per read key, its head summed, its models' tokens exact.
    let windows: BTreeMap<(String, i64), _> = written
        .iter()
        .filter_map(|n| match n {
            Native::Usage(cell) => Some(((cell.bucket.clone(), cell.window_start), cell)),
            _ => None,
        })
        .collect();
    assert_eq!(
        windows.keys().cloned().collect::<Vec<_>>(),
        [
            ("g1".to_owned(), W2),
            ("vk_a".to_owned(), W1),
            ("vk_b".to_owned(), W3)
        ],
        "{backend}: one usage record per 1.5.5 read key"
    );
    let models = |cell: &records::UsageCell| -> BTreeMap<String, Vec<(String, u64)>> {
        assert_eq!(cell.lanes.len(), cell.classes.len(), "{backend}");
        cell.lanes
            .iter()
            .zip(&cell.classes)
            .map(|((model, _), counts)| (model.clone(), sorted(counts.clone())))
            .collect()
    };
    let w1 = windows[&("vk_a".to_owned(), W1)];
    assert!(!w1.headless, "{backend}");
    assert_eq!(
        (w1.head.requests, w1.head.billable_requests),
        (5, 4),
        "{backend}: the read key's requests"
    );
    assert_eq!(
        models(w1),
        BTreeMap::from([
            (
                "claude".to_owned(),
                classes(&[("input", s6(7)), ("output", s6(8)), ("cache_write", s6(1))])
            ),
            (
                "gpt".to_owned(),
                classes(&[
                    ("input", s6(100)),
                    ("output", s6(20)),
                    ("cache_read", s6(3))
                ])
            ),
        ]),
        "{backend}"
    );
    let w2 = windows[&("g1".to_owned(), W2)];
    assert!(w2.headless, "{backend}: no head row");
    assert_eq!(
        (w2.head.requests, w2.head.billable_requests),
        (0, 0),
        "{backend}"
    );
    assert_eq!(
        models(w2),
        BTreeMap::from([("gpt".to_owned(), classes(&[("output", s6(10))]))]),
        "{backend}: a negative token count reads as 0"
    );
    let w3 = windows[&("vk_b".to_owned(), W3)];
    assert!(!w3.headless, "{backend}");
    assert_eq!(
        (w3.head.requests, w3.head.billable_requests),
        (0, 2),
        "{backend}: a negative request count reads as 0"
    );
    assert!(models(w3).is_empty(), "{backend}");

    // The exact spend per key: every metering row, by key, by class; the day bucket as 1.5.5 read it.
    type Meter = (String, String, String, String, String, String, u64, u64);
    let mut meters: Vec<Meter> = Vec::new();
    let mut spend: BTreeMap<String, BTreeMap<String, u64>> = BTreeMap::new();
    let mut requests: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for native in written.iter() {
        let Native::Metering(row) = native else {
            continue;
        };
        meters.push((
            row.bucket.clone(),
            row.key_id.clone(),
            row.provider.clone(),
            row.lane.clone(),
            row.key_group_at_use.clone(),
            row.pricing_version.clone(),
            row.units.requests,
            row.units.billable_requests,
        ));
        let entry = requests.entry(row.key_id.clone()).or_default();
        entry.0 += row.units.requests;
        entry.1 += row.units.billable_requests;
        for (class, n) in &row.classes {
            *spend
                .entry(row.key_id.clone())
                .or_default()
                .entry(class.clone())
                .or_default() += n;
        }
    }
    meters.sort();
    let meter = |b: &str, k: &str, p: &str, m: &str, g: &str, r: u64, br: u64| {
        (
            b.to_owned(),
            k.to_owned(),
            p.to_owned(),
            m.to_owned(),
            g.to_owned(),
            "v3".to_owned(),
            r,
            br,
        )
    };
    assert_eq!(
        meters,
        [
            meter("20400", "vk_a", "anthropic", "claude", "g1", 1, 1),
            meter("20400", "vk_a", "openai", "gpt", "g1", 3, 3),
            meter("20401", "vk_b", "openai", "gpt", "", 2, 0),
        ],
        "{backend}: every metering row, its day bucket as 1.5.5 read it"
    );
    assert_eq!(
        requests,
        BTreeMap::from([("vk_a".to_owned(), (4, 4)), ("vk_b".to_owned(), (2, 0))]),
        "{backend}: requests per key"
    );
    assert_eq!(
        spend,
        BTreeMap::from([
            (
                "vk_a".to_owned(),
                BTreeMap::from([
                    ("cache_write".to_owned(), s6(1)),
                    ("input".to_owned(), s6(1_250_000 + 7)),
                    ("output".to_owned(), s6(2_000 + 8)),
                ])
            ),
            (
                "vk_b".to_owned(),
                BTreeMap::from([
                    ("input".to_owned(), s6(10)),
                    ("output".to_owned(), s6(MAX_WHOLE_UNITS)),
                ])
            ),
        ]),
        "{backend}: the exact spend per key (a negative count reads as 0, the largest count fits)"
    );
}

fn rows_of(tables: &[Table]) -> u64 {
    tables.iter().map(|t| t.rows.len() as u64).sum()
}

#[test]
fn r0_row_ledger_sqlite_migrates_exactly() {
    let tables = sqlite();
    let store = import(&tables);
    let report = migrate(&store).expect("the sqlite ledger migrates");
    assert_ledger("sqlite", &store, &report, rows_of(&tables));
}

#[test]
fn r0_row_ledger_mysql_migrates_exactly() {
    let tables = mysql();
    let store = import(&tables);
    let report = migrate(&store).expect("the mysql ledger migrates");
    assert_ledger("mysql", &store, &report, rows_of(&tables));
}

#[test]
fn r0_row_ledger_postgres_migrates_exactly() {
    let tables = postgres();
    let store = import(&tables);
    let report = migrate(&store).expect("the postgres ledger migrates");
    assert_ledger("postgres", &store, &report, rows_of(&tables));
}

/// A read key's rows that do not sort together (another table between them, a page boundary) still
/// fold into one record: the postgres head and model rows sit in two tables.
#[test]
fn r0_row_ledger_a_read_key_split_across_tables_folds_once() {
    let tables = postgres();
    let store = import(&tables);
    migrate(&store).expect("migrates");
    let usage = store
        .written
        .borrow()
        .iter()
        .filter(|n| matches!(n, Native::Usage(_)))
        .count();
    assert_eq!(usage, 3, "one usage record per read key");
}

// ---- the four refusals: the step stops naming the table id and writes nothing ----

fn refused(store: &Import, table: &str) -> records::Refusal {
    let before = store.rows.borrow().clone();
    let refusal = migrate(store).expect_err("refused");
    assert!(
        refusal.to_string().contains(table),
        "the refusal names the table id `{table}`: {refusal}"
    );
    assert!(store.written.borrow().is_empty(), "nothing written");
    assert_eq!(*store.rows.borrow(), before, "IMPORT untouched");
    refusal
}

#[test]
fn r0_row_ledger_an_unknown_legacy_table_is_refused() {
    let mut tables = sqlite();
    tables.push(Table {
        id: "usage_quota",
        role: 42,
        names: &["bucket_id", "requests"],
        pk: &["bucket_id"],
        rows: vec![vec![text("vk_a"), int(1)]],
    });
    let store = import(&tables);
    let refusal = refused(&store, "usage_quota");
    assert_eq!(refusal.word(), "BOUNDS", "{refusal}");
}

#[test]
fn r0_row_ledger_a_row_with_no_head_is_refused() {
    let store = import(&sqlite());
    store
        .rows
        .borrow_mut()
        .remove(&cells::key(HEAD, &[text("usage_metering")]));
    let refusal = refused(&store, "usage_metering");
    assert_eq!(refusal.word(), "BOUNDS", "{refusal}");
}

#[test]
fn r0_row_ledger_a_row_whose_cell_count_differs_from_its_head_is_refused() {
    let store = import(&mysql());
    {
        let mut rows = store.rows.borrow_mut();
        let (key, value) = rows
            .iter()
            .find(|(key, value)| {
                key.first() == Some(&ROW)
                    && matches!(
                        cells::decode(value).unwrap().first(),
                        Some(Cell::Text("usage_windows"))
                    )
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .unwrap();
        let mut short = cells::decode(&value).unwrap();
        short.pop();
        let short = cells::value(&short);
        rows.insert(key, short);
    }
    let refusal = refused(&store, "usage_windows");
    assert_eq!(refusal.word(), "BOUNDS", "{refusal}");
}

#[test]
fn r0_row_ledger_a_count_that_does_not_fit_is_refused() {
    let mut tables = postgres();
    let metering = tables
        .iter_mut()
        .find(|t| t.id == "usage_metering")
        .unwrap();
    metering.rows[0][4] = int(i64::try_from(MAX_WHOLE_UNITS + 1).unwrap());
    let store = import(&tables);
    let refusal = refused(&store, "usage_metering");
    assert_eq!(refusal.word(), "BOUNDS", "{refusal}");
}

/// Money is never guessed: two rows for one model in one read key (mysql rows that differ only by
/// bucket_scope; 1.5.5 never writes this) refuse rather than merge.
#[test]
fn r0_row_ledger_a_model_twice_in_one_read_key_is_refused() {
    let mut tables = mysql();
    let usage = tables.iter_mut().find(|t| t.id == "usage_windows").unwrap();
    usage.rows.push(vec![
        int(W1),
        text("group"),
        text("vk_a"),
        text("gpt"),
        int(1),
        int(1),
        int(1),
        int(0),
        int(0),
        int(0),
    ]);
    let store = import(&tables);
    let refusal = refused(&store, "usage_windows");
    assert_eq!(refusal.word(), "UNKNOWN", "{refusal}");
}

// ---- core's key moves (formats/1.5.5/key-moves.tsv, `record` rows) ----

const USAGE_1_5_5: &[&str] = &[
    "window_start",
    "bucket_id",
    "model",
    "requests",
    "billable_requests",
    "tokens_input",
    "tokens_output",
    "tokens_cache_read",
    "tokens_cache_write",
];
const USAGE_1_6: &[&str] = &[
    "window_start",
    "bucket_id",
    "lane",
    "requests",
    "billable_requests",
    "tokens_input",
    "tokens_output",
    "tokens_cache_read",
    "tokens_cache_write",
];
const METERING_1_5_5: &[&str] = &[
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
];
const METERING_1_6: &[&str] = &[
    "bucket",
    "key_id",
    "provider",
    "lane",
    "key_group_at_use",
    "pricing_version",
    "requests",
    "billable_requests",
    "tokens_input",
    "tokens_output",
    "tokens_cache_read",
    "tokens_cache_write",
];

/// One ledger, its lane column spelled `lane` (the 1.6.0 name) or as the 1.5.5 heads spell it.
fn spelled(
    usage: &'static [&'static str],
    usage_pk: &'static [&'static str],
    metering: &'static [&'static str],
    metering_pk: &'static [&'static str],
) -> Vec<Table> {
    vec![
        Table {
            id: "usage_windows",
            role: USAGE,
            names: usage,
            pk: usage_pk,
            rows: vec![
                vec![
                    int(W1),
                    text("vk_a"),
                    text(""),
                    int(12),
                    int(11),
                    int(0),
                    int(0),
                    int(0),
                    int(0),
                ],
                vec![
                    int(W1),
                    text("vk_a"),
                    text("claude"),
                    int(0),
                    int(0),
                    int(1200),
                    int(340),
                    int(5000),
                    int(250),
                ],
                vec![
                    int(W2),
                    text("vk_a"),
                    text("gpt-4o"),
                    int(0),
                    int(0),
                    int(-5),
                    int(90),
                    int(0),
                    int(12),
                ],
            ],
        },
        Table {
            id: "usage_metering",
            role: METERING,
            names: metering,
            pk: metering_pk,
            rows: vec![vec![
                text("19675"),
                text("vk_a"),
                text("anthropic"),
                text("claude"),
                text("g1"),
                text("v3"),
                int(7),
                int(7),
                int(1200),
                int(340),
                int(5000),
                int(250),
            ]],
        },
    ]
}

/// KEY MOVES, money: a 1.5.5 head spells the lane column with its 1.5.5 name; core reads it as
/// `lane` (the data file's `record` rows) and writes exactly the records the same ledger spelled
/// `lane` gives: every native record, every count and the report identical, each lane the string
/// 1.5.5 stored.
#[test]
fn r0_row_ledger_the_1_5_5_lane_column_spelling_converts_with_every_value_identical() {
    let old = import(&spelled(
        USAGE_1_5_5,
        &["window_start", "bucket_id", "model"],
        METERING_1_5_5,
        &["bucket", "key_id", "provider", "model"],
    ));
    let new = import(&spelled(
        USAGE_1_6,
        &["window_start", "bucket_id", "lane"],
        METERING_1_6,
        &["bucket", "key_id", "provider", "lane"],
    ));
    let old_report = migrate(&old).expect("the 1.5.5 spelling converts");
    let new_report = migrate(&new).expect("the 1.6.0 spelling converts");
    assert_eq!(old_report, new_report);
    assert_eq!(old_report.legacy_rows, 4);
    let written = old.written.borrow().clone();
    assert_eq!(written, *new.written.borrow());
    let metering: Vec<&records::Metering> = written
        .iter()
        .filter_map(|native| match native {
            Native::Metering(row) => Some(row),
            _ => None,
        })
        .collect();
    assert_eq!(metering.len(), 1, "{written:?}");
    assert_eq!(metering[0].lane, "claude");
    assert_eq!(metering[0].units.requests, 7);
    assert!(
        metering[0]
            .classes
            .iter()
            .any(|(class, count)| class == "input" && *count == 1_200_000_000),
        "{metering:?}"
    );
    let mut lanes: Vec<&str> = written
        .iter()
        .filter_map(|native| match native {
            Native::Usage(cell) => Some(cell),
            _ => None,
        })
        .flat_map(|cell| cell.lanes.iter().map(|(lane, _)| lane.as_str()))
        .collect();
    lanes.sort();
    assert_eq!(lanes, ["claude", "gpt-4o"], "{written:?}");
    // Everything consumed: IMPORT is empty, as after any completed records step.
    assert!(
        old.rows.borrow().is_empty(),
        "{:?}",
        old.rows.borrow().keys()
    );
}

/// A head naming both spellings of the lane column is a half-renamed table: refused BOUNDS naming
/// it, before any write, IMPORT untouched.
#[test]
fn r0_row_ledger_a_head_naming_both_lane_spellings_is_refused() {
    const BOTH: &[&str] = &[
        "window_start",
        "bucket_id",
        "model",
        "lane",
        "requests",
        "billable_requests",
        "tokens_input",
        "tokens_output",
        "tokens_cache_read",
        "tokens_cache_write",
    ];
    let store = import(&[Table {
        id: "usage_windows",
        role: USAGE,
        names: BOTH,
        pk: &["window_start", "bucket_id", "model"],
        rows: vec![vec![
            int(W1),
            text("vk_a"),
            text("claude"),
            text("claude"),
            int(1),
            int(1),
            int(0),
            int(0),
            int(0),
            int(0),
        ]],
    }]);
    let before = store.rows.borrow().clone();
    let refusal = migrate(&store).expect_err("a half-renamed head is refused");
    assert_eq!(refusal.word(), "BOUNDS", "{refusal}");
    let text = refusal.to_string();
    assert!(
        text.contains("usage_windows") && text.contains("half-renamed"),
        "{text}"
    );
    assert!(store.written.borrow().is_empty());
    assert_eq!(*store.rows.borrow(), before);
}

/// A 1.5.5 usage row set (its lane column spelled `model`) reads back as the usage ledger's
/// `lanes` with the same lane names and the same per-lane counts as the 1.6.0 spelling, and the
/// metering row as `lane` with the same value and counts.
#[test]
fn r0_row_ledger_1_5_5_model_rows_read_back_as_lanes_with_identical_counts() {
    let read = |usage: &'static [&'static str],
                usage_pk: &'static [&'static str],
                metering: &'static [&'static str],
                metering_pk: &'static [&'static str]| {
        let store = import(&spelled(usage, usage_pk, metering, metering_pk));
        migrate(&store).expect("converts");
        let written = store.written.borrow().clone();
        let mut usage_lanes: Vec<(String, Vec<(String, u64)>)> = Vec::new();
        type MeteringRow = (String, u64, Vec<(String, u64)>);
        let mut metering_rows: Vec<MeteringRow> = Vec::new();
        for native in &written {
            match native {
                Native::Usage(cell) => {
                    for ((lane, _), counts) in cell.lanes.iter().zip(&cell.classes) {
                        let mut counts = counts.clone();
                        counts.sort();
                        usage_lanes.push((lane.clone(), counts));
                    }
                }
                Native::Metering(row) => {
                    let mut classes = row.classes.clone();
                    classes.sort();
                    metering_rows.push((row.lane.clone(), row.units.requests, classes));
                }
                _ => {}
            }
        }
        usage_lanes.sort();
        metering_rows.sort();
        (usage_lanes, metering_rows)
    };
    let (old_usage, old_metering) = read(
        USAGE_1_5_5,
        &["window_start", "bucket_id", "model"],
        METERING_1_5_5,
        &["bucket", "key_id", "provider", "model"],
    );
    let (new_usage, new_metering) = read(
        USAGE_1_6,
        &["window_start", "bucket_id", "lane"],
        METERING_1_6,
        &["bucket", "key_id", "provider", "lane"],
    );
    assert_eq!(old_usage, new_usage, "usage lanes: identical values");
    assert_eq!(old_metering, new_metering, "metering rows: identical");
    let names: Vec<&str> = old_usage.iter().map(|(lane, _)| lane.as_str()).collect();
    assert_eq!(names, ["claude", "gpt-4o"]);
    assert_eq!(old_metering.len(), 1);
    assert_eq!(old_metering[0].0, "claude");
    assert_eq!(old_metering[0].1, 7);
}
