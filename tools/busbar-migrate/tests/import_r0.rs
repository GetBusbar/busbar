// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit and end-to-end tests for the `busbar.import.r0` -> 1.6.0 engine record importer.

use std::collections::BTreeMap;
use std::sync::Mutex;

use busbar_contract::persistence::cells::{self, table, Cell, IMPORT_NS};
use busbar_migrate::import_r0::decode::{
    self_subject_id, LegacyColumns, Refusal, Summary, SUMMARY_KEY,
};
use busbar_migrate::import_r0::encode::{
    audit_admin_chain_reg, check_format_manifest, framed, host_address, partition, partition_index,
    AT_REST_INSTANCE, AT_REST_KIDS_KEY, AT_REST_KID_SCHEMA, AUDIT_ADMIN_SCHEMA, AUDIT_INSTANCE,
    AUDIT_LEGACY_SCHEMA, AUDIT_MIGRATE_NS, FORMAT_KEY, FORMAT_NAMESPACE, KEYS_INSTANCE,
    KEYS_SCHEMA, KEYS_TABLE_KEY, LEGACY_DENY_SCHEMA, LEGACY_REV_KEY, LEGACY_REV_SCHEMA,
    RETIRED_FORMAT_NAMESPACE, SHARED_METERING, SHARED_USAGE,
};
use busbar_migrate::import_r0::{run, CommitOutcome, ImportStore, Inputs, RawCommitRow, ScanPage};
use busbar_migrate::sealer::Sealer;
use busbar_plugin_sdk::codec::hex_lower;
use busbar_plugin_sdk::json;
use busbar_plugin_sdk::secure::SecureVec;

type RowMap = BTreeMap<([u8; 16], Vec<u8>), Vec<u8>>;

struct FakeStore {
    dataset: [u8; 16],
    writer: [u8; 16],
    rows: Mutex<RowMap>,
    commits: Mutex<usize>,
    fail_on_commit: Mutex<Option<usize>>,
    conflict_on_summary_delete: Mutex<bool>,
    freeze_observed: Mutex<bool>,
}

impl FakeStore {
    fn new() -> Self {
        Self {
            dataset: [0x11; 16],
            writer: [0x22; 16],
            rows: Mutex::new(BTreeMap::new()),
            commits: Mutex::new(0),
            fail_on_commit: Mutex::new(None),
            conflict_on_summary_delete: Mutex::new(false),
            freeze_observed: Mutex::new(false),
        }
    }

    fn put(&self, ns: [u8; 16], key: Vec<u8>, val: Vec<u8>) {
        self.rows
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert((ns, key), val);
    }

    fn get(&self, ns: [u8; 16], key: &[u8]) -> Option<Vec<u8>> {
        self.rows
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&(ns, key.to_vec()))
            .cloned()
    }

    fn ns_rows(&self, ns: [u8; 16]) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.rows
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|((n, _), _)| *n == ns)
            .map(|((_, k), v)| (k.clone(), v.clone()))
            .collect()
    }
}

impl ImportStore for FakeStore {
    fn dataset(&self) -> [u8; 16] {
        self.dataset
    }

    fn writer(&self) -> [u8; 16] {
        self.writer
    }

    fn read_raw(&self, addrs: &[([u8; 16], &[u8])]) -> Result<Vec<Option<SecureVec>>, Refusal> {
        let map = self.rows.lock().unwrap_or_else(|p| p.into_inner());
        Ok(addrs
            .iter()
            .map(|(ns, k)| {
                map.get(&(*ns, (*k).to_vec()))
                    .map(|v| SecureVec::from(v.as_slice()))
            })
            .collect())
    }

    fn scan_raw(
        &self,
        namespace: [u8; 16],
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<ScanPage, Refusal> {
        let map = self.rows.lock().unwrap_or_else(|p| p.into_inner());
        let mut rows = Vec::new();
        let mut next = None;
        for ((ns, k), v) in map.iter() {
            if *ns != namespace || !k.starts_with(prefix) {
                continue;
            }
            if let Some(a) = after {
                if k.as_slice() <= a {
                    continue;
                }
            }
            if rows.len() == limit {
                next = rows.last().map(|(lk, _): &(Vec<u8>, SecureVec)| lk.clone());
                break;
            }
            rows.push((k.clone(), SecureVec::from(v.as_slice())));
        }
        Ok(ScanPage { rows, next })
    }

    fn commit_raw(
        &self,
        conditions: &[RawCommitRow],
        writes: &[RawCommitRow],
    ) -> Result<CommitOutcome, Refusal> {
        let mut count = self.commits.lock().unwrap_or_else(|p| p.into_inner());
        *count += 1;
        let current = *count;
        drop(count);

        if *self
            .fail_on_commit
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            == Some(current)
        {
            return Err(Refusal::Store("simulated crash before commit".to_owned()));
        }

        let deletes_summary = writes
            .iter()
            .any(|(ns, k, v)| *ns == IMPORT_NS.0 && k.as_slice() == SUMMARY_KEY && v.is_none());
        if deletes_summary
            && *self
                .conflict_on_summary_delete
                .lock()
                .unwrap_or_else(|p| p.into_inner())
        {
            return Ok(CommitOutcome::Conflict);
        }

        let mut map = self.rows.lock().unwrap_or_else(|p| p.into_inner());
        for (ns, k, expected) in conditions {
            let actual = map.get(&(*ns, k.clone()));
            match (actual, expected) {
                (None, None) => {}
                (Some(a), Some(e)) if a.as_slice() == e.as_slice() => {}
                _ => return Ok(CommitOutcome::Conflict),
            }
        }
        if deletes_summary {
            // Confirm FREEZE-CONTRACT.md: SUMMARY delete must be guarded by exact SUMMARY bytes.
            let guarded = conditions
                .iter()
                .any(|(ns, k, v)| *ns == IMPORT_NS.0 && k.as_slice() == SUMMARY_KEY && v.is_some());
            assert!(
                guarded,
                "SUMMARY deletion commit must guard exact SUMMARY bytes for store FREEZE"
            );
            *self
                .freeze_observed
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = true;
        }
        for (ns, k, val) in writes {
            match val {
                Some(v) => {
                    map.insert((*ns, k.clone()), v.as_slice().to_vec());
                }
                None => {
                    map.remove(&(*ns, k.clone()));
                }
            }
        }
        Ok(CommitOutcome::Applied)
    }
}

fn sha256_hex(s: &str) -> String {
    hex_lower(&busbar_crypto::sha256(s.as_bytes()))
}

fn audit_hash(
    prev: &str,
    seq: u64,
    ts: u64,
    action: &str,
    resource: &str,
    outcome: &str,
    principal: &str,
) -> String {
    sha256_hex(&format!(
        "{prev}|{seq}|{ts}|{action}|{resource}|{outcome}|{principal}"
    ))
}

fn put_head(store: &FakeStore, table_name: &str, role: u8, pk_cells: i64, cols: &[&str]) {
    let key = cells::key(table::HEAD, &[Cell::Text(table_name)]);
    let mut vals = vec![
        Cell::Text(table_name),
        Cell::Int(i64::from(role)),
        Cell::Int(pk_cells),
    ];
    for c in cols {
        vals.push(Cell::Text(c));
    }
    store.put(IMPORT_NS.0, key, cells::value(&vals));
}

fn put_legacy_row(store: &FakeStore, table_name: &str, pk: &[Cell<'_>], cols: &[Cell<'_>]) {
    let mut kcells = vec![Cell::Text(table_name)];
    kcells.extend_from_slice(pk);
    let mut vcells = vec![Cell::Text(table_name)];
    vcells.extend_from_slice(cols);
    store.put(
        IMPORT_NS.0,
        cells::key(table::ROW, &kcells),
        cells::value(&vcells),
    );
}

fn put_summary(store: &FakeStore, last: u8, counts: &[(u8, u64, u64)]) {
    let mut tags = [[0u64; 4]; 9];
    for &(tag, src, emit) in counts {
        tags[usize::from(tag)] = [src, emit, 0, 0];
    }
    let summary = Summary {
        physical_from: 6,
        physical_to: 7,
        last,
        tags,
        headless_cells: 0,
        ignored: 0,
        digest: vec![0xab; 32],
    };
    store.put(
        IMPORT_NS.0,
        SUMMARY_KEY.to_vec(),
        summary.encode().as_slice().to_vec(),
    );
}

/// Seeds a complete 1.5.5 staged dataset matching what sqlite/postgres/mysql/valkey plugins write.
fn seed_full_155_dataset(store: &FakeStore, signing_key: &[u8; 32]) -> String {
    let self_id = self_subject_id(signing_key, "alice@example.com", 0);

    // 1. Legacy `keys` table (R0_HEAD + 3 R0_ROWs: active key, revoked key, self-serve key).
    put_head(
        store,
        "keys",
        table::KEY,
        1,
        &[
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
    );
    put_legacy_row(
        store,
        "keys",
        &[Cell::Text("vk_active")],
        &[
            Cell::Text("vk_active"),
            Cell::Text("prod-app"),
            Cell::Text("team-a"),
            Cell::Null, // 1.5.5 NULL -> 1.6.0 ["*"]
            Cell::Text(r#"{"env":"prod"}"#),
            Cell::Int(1),
            Cell::Text("binding:vk_active:g3"),
            Cell::Int(1_700_000_000),
            Cell::Int(1_700_000_000),
            Cell::Null,
            Cell::Null,
            Cell::Int(5),
        ],
    );
    put_legacy_row(
        store,
        "keys",
        &[Cell::Text("vk_revoked")],
        &[
            Cell::Text("vk_revoked"),
            Cell::Text("old-key"),
            Cell::Null,
            Cell::Text(r#"["fast"]"#),
            Cell::Text("{}"),
            Cell::Int(1),
            Cell::Text("binding:vk_revoked:gen1"),
            Cell::Int(1_700_000_010),
            Cell::Int(1_700_000_010),
            Cell::Null,
            Cell::Null,
            Cell::Int(6),
        ],
    );
    put_legacy_row(
        store,
        "keys",
        &[Cell::Text(&self_id)],
        &[
            Cell::Text(&self_id),
            Cell::Text("self-serve key (alice@example.com)"),
            Cell::Text("user:alice@example.com"),
            Cell::Null,
            Cell::Text("{}"),
            Cell::Int(1),
            Cell::Text(&format!("binding:{self_id}:0")),
            Cell::Int(1_700_000_020),
            Cell::Int(1_700_000_020),
            Cell::Null,
            Cell::Null,
            Cell::Int(7),
        ],
    );

    // 2. Core-kind `credentials` (1 live recoverable, 1 revoked recoverable).
    store.put(
        IMPORT_NS.0,
        cells::key(table::CREDENTIAL, &[Cell::Text("cred_live")]),
        cells::value(&[
            Cell::Text("cred_live"),
            Cell::Text("vk_active"),
            Cell::Text("sigv4"),
            Cell::Int(0),
            Cell::Text("AKIAEXAMPLE1"),
            Cell::Text("v1:plain:super-secret-value"),
            Cell::Text("recoverable"),
            Cell::Int(1_700_000_100),
            Cell::Int(1_700_000_100),
            Cell::Null,
            Cell::Null,
            Cell::Null,
            Cell::Int(8),
        ]),
    );
    store.put(
        IMPORT_NS.0,
        cells::key(table::CREDENTIAL, &[Cell::Text("cred_rev")]),
        cells::value(&[
            Cell::Text("cred_rev"),
            Cell::Text("vk_active"),
            Cell::Text("sigv4"),
            Cell::Int(1),
            Cell::Text("AKIAEXPIRED2"),
            Cell::Text("v1:plain:revoked-secret"),
            Cell::Text("recoverable"),
            Cell::Int(1_700_000_100),
            Cell::Int(1_700_000_200),
            Cell::Null,
            Cell::Int(1_700_000_200),
            Cell::Text("rotated"),
            Cell::Int(9),
        ]),
    );

    // 3. Core-kind `store_revision`.
    store.put(
        IMPORT_NS.0,
        cells::key(table::REVISION, &[Cell::Int(1)]),
        cells::value(&[Cell::Int(42)]),
    );

    // 4. Core-kind `denylist` (1 key revocation + 1 non-key subject).
    store.put(
        IMPORT_NS.0,
        cells::key(table::DENY, &[Cell::Text("vk_revoked")]),
        cells::value(&[
            Cell::Text("vk_revoked"),
            Cell::Text("key_revoked"),
            Cell::Int(1_700_000_300),
        ]),
    );
    store.put(
        IMPORT_NS.0,
        cells::key(table::DENY, &[Cell::Text("external_sub_9")]),
        cells::value(&[
            Cell::Text("external_sub_9"),
            Cell::Text("manual"),
            Cell::Int(1_700_000_301),
        ]),
    );

    // 5. Legacy `usage_windows` (head + 2 lane rows for same `(bucket_id, window_start)`).
    put_head(
        store,
        "usage_windows",
        table::USAGE,
        3,
        &[
            "window_start",
            "bucket_id",
            "bucket_scope",
            "model",
            "requests",
            "billable_requests",
            "tokens_input",
            "tokens_output",
            "tokens_cache_read",
            "tokens_cache_write",
        ],
    );
    put_legacy_row(
        store,
        "usage_windows",
        &[
            Cell::Int(1_700_000_400),
            Cell::Text("team-a"),
            Cell::Text(""),
        ],
        &[
            Cell::Int(1_700_000_400),
            Cell::Text("team-a"),
            Cell::Text("group"),
            Cell::Text(""),
            Cell::Int(5),
            Cell::Int(4),
            Cell::Int(0),
            Cell::Int(0),
            Cell::Int(0),
            Cell::Int(0),
        ],
    );
    put_legacy_row(
        store,
        "usage_windows",
        &[
            Cell::Int(1_700_000_400),
            Cell::Text("team-a"),
            Cell::Text("claude-sonnet"),
        ],
        &[
            Cell::Int(1_700_000_400),
            Cell::Text("team-a"),
            Cell::Text("group"),
            Cell::Text("claude-sonnet"),
            Cell::Int(3),
            Cell::Int(3),
            Cell::Int(100),
            Cell::Int(50),
            Cell::Int(20),
            Cell::Int(10),
        ],
    );

    // 6. Legacy `usage_metering` (1 row).
    put_head(
        store,
        "usage_metering",
        table::METERING,
        5,
        &[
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
    );
    put_legacy_row(
        store,
        "usage_metering",
        &[
            Cell::Int(1_700_006_400),
            Cell::Text("vk_active"),
            Cell::Text("anthropic"),
            Cell::Text("claude-sonnet"),
            Cell::Text("team-a"),
        ],
        &[
            Cell::Int(1_700_006_400),
            Cell::Text("vk_active"),
            Cell::Text("anthropic"),
            Cell::Text("claude-sonnet"),
            Cell::Text("team-a"),
            Cell::Text("v1"),
            Cell::Int(10),
            Cell::Int(9),
            Cell::Int(200),
            Cell::Int(80),
            Cell::Int(5),
            Cell::Int(2),
        ],
    );

    // 7. Core-kind `audit_log` (2 valid scheme-1 chained rows).
    let h1 = audit_hash(
        "",
        1,
        1_700_000_000,
        "key.create",
        "key:vk_active",
        "applied",
        "admin",
    );
    let h2 = audit_hash(
        &h1,
        2,
        1_700_000_300,
        "key.revoke",
        "key:vk_revoked",
        "applied",
        "admin",
    );
    store.put(
        IMPORT_NS.0,
        cells::key(table::AUDIT, &[Cell::Int(1)]),
        cells::value(&[
            Cell::Int(1),
            Cell::Int(1_700_000_000),
            Cell::Text("key.create"),
            Cell::Text("key:vk_active"),
            Cell::Text("applied"),
            Cell::Text("admin"),
            Cell::Text(""),
            Cell::Text(&h1),
        ]),
    );
    store.put(
        IMPORT_NS.0,
        cells::key(table::AUDIT, &[Cell::Int(2)]),
        cells::value(&[
            Cell::Int(2),
            Cell::Int(1_700_000_300),
            Cell::Text("key.revoke"),
            Cell::Text("key:vk_revoked"),
            Cell::Text("applied"),
            Cell::Text("admin"),
            Cell::Text(&h1),
            Cell::Text(&h2),
        ]),
    );

    // SUMMARY counting tags 1..=8 (legacy rows = 3 keys + 2 usage + 1 metering = 6).
    put_summary(
        store,
        table::ROW,
        &[
            (table::CREDENTIAL, 2, 2),
            (table::REVISION, 1, 1),
            (table::DENY, 2, 2),
            (table::AUDIT, 2, 2),
            (table::ROW, 6, 6),
        ],
    );

    self_id
}

#[test]
fn empty_import_namespace_is_idempotent_noop() {
    let store = FakeStore::new();
    let res = run(&store, &Inputs::default()).expect("empty store succeeds");
    assert!(res.is_none());
    assert_eq!(*store.commits.lock().unwrap_or_else(|p| p.into_inner()), 0);
}

#[test]
fn full_155_dataset_imports_cleanly_triggers_freeze_and_matches_engine_formats() {
    let store = FakeStore::new();
    let signing_key = [0x5au8; 32];
    let self_id = seed_full_155_dataset(&store, &signing_key);

    let inputs = Inputs {
        signing_key: Some(signing_key),
        self_provider: Some("okta".to_owned()),
        legacy: LegacyColumns::llm_default(),
    };

    let report = run(&store, &inputs)
        .expect("full import succeeds")
        .expect("import produced report");

    assert_eq!(report.keys, 3);
    assert_eq!(report.credentials_sealed, 1);
    assert_eq!(report.denylist, 2);
    assert_eq!(report.revision, Some(42));
    assert_eq!(report.usage, 1);
    assert_eq!(report.metering, 1);
    assert_eq!(report.audit, 2);
    assert_eq!(report.audit_breaks, 0);
    assert_eq!(report.legacy_rows, 6);
    assert_eq!(report.self_keys_verified, 1);
    assert_eq!(report.self_keys_unverified, 0);

    // IMPORT_NS must be completely drained and FREEZE trigger observed.
    assert!(store.ns_rows(IMPORT_NS.0).is_empty());
    assert!(*store
        .freeze_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner()));

    // Verify busbar.keys / keys.v1 / table matches busbar-engine/src/authn.rs format.
    let (k_ns, k_key) = host_address(KEYS_INSTANCE, KEYS_SCHEMA, KEYS_TABLE_KEY).expect("addr");
    let raw_table = store.get(k_ns, &k_key).expect("keys table written");
    let doc = json::parse_value(&raw_table).expect("valid keys JSON");
    let keys = doc["keys"].as_array().expect("keys array");
    assert_eq!(keys.len(), 3);

    let active = keys
        .iter()
        .find(|k| k["id"].as_str() == Some("vk_active"))
        .expect("vk_active");
    assert_eq!(active["generation"].as_str(), Some("g3"));
    assert_eq!(active["rotation_count"].as_u64(), Some(2));
    assert_eq!(active["revoked"].as_bool(), Some(false));
    assert_eq!(active["enabled"].as_bool(), Some(true));
    assert_eq!(active["grants"][0][0].as_str(), Some("allowed_pools"));
    assert_eq!(active["grants"][0][1].as_str(), Some(r#"["*"]"#));

    let revoked = keys
        .iter()
        .find(|k| k["id"].as_str() == Some("vk_revoked"))
        .expect("vk_revoked");
    assert_eq!(revoked["revoked"].as_bool(), Some(true));
    assert_eq!(revoked["enabled"].as_bool(), Some(false));
    assert_eq!(revoked["generation"].as_str(), Some("gen1"));

    let self_key = keys
        .iter()
        .find(|k| k["id"].as_str() == Some(self_id.as_str()))
        .expect("self key");
    assert_eq!(self_key["idp"][0].as_str(), Some("okta"));
    assert_eq!(self_key["idp"][1].as_str(), Some("alice@example.com"));

    // Verify issued credential is sealed and decryptable under engine's AAD.
    let issued = doc["issued"].as_array().expect("issued array");
    assert_eq!(issued.len(), 1, "only live recoverable credential kept");
    assert_eq!(issued[0][0].as_str(), Some("vk_active"));
    assert_eq!(issued[0][1].as_str(), Some("sigv4"));
    assert_eq!(issued[0][2].as_str(), Some("AKIAEXAMPLE1"));
    let env = issued[0][3].as_str().expect("sealed envelope");
    assert!(env.starts_with("v1:aead:"));
    let sealer = Sealer::of_material(&signing_key).expect("sealer");
    let opened = sealer
        .open_credential(["vk_active", "", "sigv4", "AKIAEXAMPLE1"], env)
        .expect("engine AAD decrypts sealed credential");
    assert_eq!(opened.as_slice(), b"super-secret-value");

    // Verify at-rest kid fence marker.
    let (kid_ns, kid_key) =
        host_address(AT_REST_INSTANCE, AT_REST_KID_SCHEMA, AT_REST_KIDS_KEY).expect("kid addr");
    assert_eq!(
        store.get(kid_ns, &kid_key).as_deref(),
        Some(sealer.kid().as_bytes())
    );

    // Verify non-key denylist and revision preserved.
    let (deny_ns, deny_key) =
        host_address(KEYS_INSTANCE, LEGACY_DENY_SCHEMA, b"external_sub_9").expect("deny addr");
    assert!(store.get(deny_ns, &deny_key).is_some());
    let (rev_ns, rev_key) =
        host_address(KEYS_INSTANCE, LEGACY_REV_SCHEMA, LEGACY_REV_KEY).expect("rev addr");
    assert_eq!(
        store.get(rev_ns, &rev_key).as_deref(),
        Some(b"42".as_slice())
    );

    // Verify busbar.usage.v1 index + folded row.
    let (u_idx_addr, u_idx_val) = partition_index(SHARED_USAGE, 1_700_000_400);
    assert_eq!(
        store.get(u_idx_addr.0, &u_idx_addr.1).as_deref(),
        Some(u_idx_val.as_slice())
    );
    let u_ns = partition(&SHARED_USAGE, &[&1_700_000_400u64.to_be_bytes()]);
    let u_key = framed(
        b'U',
        &[&SHARED_USAGE, b"team-a", &1_700_000_400u64.to_be_bytes()],
    );
    let u_doc = json::parse_value(&store.get(u_ns, &u_key).expect("usage row")).expect("json");
    assert_eq!(u_doc["version"].as_u64(), Some(1));
    assert_eq!(u_doc["record"]["requests"].as_u64(), Some(8));
    assert_eq!(u_doc["record"]["billable_requests"].as_u64(), Some(7));
    assert_eq!(
        u_doc["record"]["lanes"][0]["lane"].as_str(),
        Some("pools\u{1f}claude-sonnet")
    );
    assert_eq!(
        u_doc["record"]["lanes"][0]["usage_units"]["input"].as_u64(),
        Some(100_000_000)
    );

    // Verify busbar.meter.v1 index + row.
    let (m_idx_addr, m_idx_val) = partition_index(SHARED_METERING, 1_700_006_400);
    assert_eq!(
        store.get(m_idx_addr.0, &m_idx_addr.1).as_deref(),
        Some(m_idx_val.as_slice())
    );
    let m_ns = partition(&SHARED_METERING, &[&1_700_006_400u64.to_be_bytes()]);
    let m_key = framed(
        b'M',
        &[
            &SHARED_METERING,
            &1_700_006_400u64.to_be_bytes(),
            b"vk_active",
            "pools\u{1f}claude-sonnet".as_bytes(),
            b"anthropic",
            &0u64.to_be_bytes(),
            b"team-a",
            b"v1",
        ],
    );
    let m_doc = json::parse_value(&store.get(m_ns, &m_key).expect("meter row")).expect("json");
    assert_eq!(m_doc["version"].as_u64(), Some(1));
    assert_eq!(m_doc["record"]["requests"].as_u64(), Some(10));
    assert_eq!(
        m_doc["record"]["usage_units"]["output"].as_u64(),
        Some(80_000_000)
    );

    // Verify verified scheme-1 audit rows and chain registration.
    let (reg_addr, reg_val) = audit_admin_chain_reg().expect("reg addr");
    assert_eq!(
        store.get(reg_addr.0, &reg_addr.1).as_deref(),
        Some(reg_val.as_slice())
    );
    let (a1_ns, a1_key) =
        host_address(AUDIT_INSTANCE, AUDIT_ADMIN_SCHEMA, &1u64.to_be_bytes()).expect("a1");
    let a1_doc = json::parse_value(&store.get(a1_ns, &a1_key).expect("audit 1")).expect("json");
    assert_eq!(a1_doc["chain"].as_str(), Some("admin"));
    assert_eq!(a1_doc["action"].as_str(), Some("key.create"));

    // Verify 80-byte format manifest stamped and valid.
    let manifest = store
        .get(FORMAT_NAMESPACE, FORMAT_KEY)
        .expect("format manifest stamped");
    check_format_manifest(&manifest, store.dataset).expect("manifest passes engine checks");

    // Verify migration audit record written.
    assert_eq!(store.ns_rows(AUDIT_MIGRATE_NS).len(), 1);

    // Second run is an idempotent no-op.
    assert!(run(&store, &inputs).expect("rerun ok").is_none());
}

#[test]
fn plain_recoverable_credentials_without_signing_key_refuse_config_before_any_write() {
    let store = FakeStore::new();
    let signing_key = [0x12u8; 32];
    seed_full_155_dataset(&store, &signing_key);
    let before = store.ns_rows(IMPORT_NS.0);

    let err = run(&store, &Inputs::default()).expect_err("must refuse without signing_key");
    assert_eq!(err.word(), "CONFIG");
    assert_eq!(*store.commits.lock().unwrap_or_else(|p| p.into_inner()), 0);
    assert_eq!(store.ns_rows(IMPORT_NS.0), before, "IMPORT untouched");
}

#[test]
fn crash_mid_import_resumes_cleanly_to_completion() {
    let store = FakeStore::new();
    let signing_key = [0x33u8; 32];
    seed_full_155_dataset(&store, &signing_key);
    let inputs = Inputs {
        signing_key: Some(signing_key),
        self_provider: Some("okta".to_owned()),
        legacy: LegacyColumns::llm_default(),
    };

    // Fail on commit 2 (after identity commit succeeded, before ledger/audit/freeze).
    *store
        .fail_on_commit
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(2);
    let err = run(&store, &inputs).expect_err("commit 2 fails");
    assert_eq!(err.word(), "STORE");
    assert!(
        !store.ns_rows(IMPORT_NS.0).is_empty(),
        "IMPORT still holds unconsumed rows and SUMMARY"
    );
    assert!(!*store
        .freeze_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner()));

    // Clear fault and resume.
    *store
        .fail_on_commit
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = None;
    let resumed = run(&store, &inputs)
        .expect("resume succeeds")
        .expect("resume produced report");
    assert_eq!(resumed.usage, 1);
    assert_eq!(resumed.metering, 1);
    assert_eq!(resumed.audit, 2);
    assert!(store.ns_rows(IMPORT_NS.0).is_empty());
    assert!(*store
        .freeze_observed
        .lock()
        .unwrap_or_else(|p| p.into_inner()));
}

#[test]
fn freeze_conflict_refuses_verify_and_leaves_summary_intact() {
    let store = FakeStore::new();
    let signing_key = [0x44u8; 32];
    seed_full_155_dataset(&store, &signing_key);
    *store
        .conflict_on_summary_delete
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = true;

    let inputs = Inputs {
        signing_key: Some(signing_key),
        self_provider: None,
        legacy: LegacyColumns::llm_default(),
    };
    let err = run(&store, &inputs).expect_err("freeze conflict must refuse");
    assert_eq!(err.word(), "VERIFY");
    assert!(
        store.get(IMPORT_NS.0, SUMMARY_KEY).is_some(),
        "SUMMARY remains present when store rejects FREEZE"
    );
}

#[test]
fn summary_count_mismatch_refuses_verify_with_zero_writes() {
    let store = FakeStore::new();
    store.put(
        IMPORT_NS.0,
        cells::key(table::REVISION, &[Cell::Int(1)]),
        cells::value(&[Cell::Int(7)]),
    );
    // Claims 2 revision rows, only 1 exists.
    put_summary(&store, table::LAST, &[(table::REVISION, 2, 2)]);

    let err = run(&store, &Inputs::default()).expect_err("mismatch must refuse");
    assert_eq!(err.word(), "VERIFY");
    assert_eq!(*store.commits.lock().unwrap_or_else(|p| p.into_inner()), 0);
}

#[test]
fn audit_chain_break_archives_post_break_rows_without_poisoning_admin_journal() {
    let store = FakeStore::new();
    let h1 = audit_hash("", 1, 100, "key.create", "key:vk_1", "applied", "admin");
    store.put(
        IMPORT_NS.0,
        cells::key(table::AUDIT, &[Cell::Int(1)]),
        cells::value(&[
            Cell::Int(1),
            Cell::Int(100),
            Cell::Text("key.create"),
            Cell::Text("key:vk_1"),
            Cell::Text("applied"),
            Cell::Text("admin"),
            Cell::Text(""),
            Cell::Text(&h1),
        ]),
    );
    store.put(
        IMPORT_NS.0,
        cells::key(table::AUDIT, &[Cell::Int(2)]),
        cells::value(&[
            Cell::Int(2),
            Cell::Int(200),
            Cell::Text("key.revoke"),
            Cell::Text("key:vk_1"),
            Cell::Text("applied"),
            Cell::Text("admin"),
            Cell::Text("broken-prev-hash"),
            Cell::Text("not-a-valid-hash"),
        ]),
    );
    put_summary(&store, table::LAST, &[(table::AUDIT, 2, 2)]);

    let report = run(&store, &Inputs::default())
        .expect("import succeeds with audit break counted")
        .expect("report");
    assert_eq!(report.audit, 2);
    assert_eq!(report.audit_breaks, 1);

    let (a1_ns, a1_key) =
        host_address(AUDIT_INSTANCE, AUDIT_ADMIN_SCHEMA, &1u64.to_be_bytes()).expect("a1");
    assert!(store.get(a1_ns, &a1_key).is_some());

    let (a2_admin_ns, a2_admin_key) =
        host_address(AUDIT_INSTANCE, AUDIT_ADMIN_SCHEMA, &2u64.to_be_bytes()).expect("a2 admin");
    assert!(
        store.get(a2_admin_ns, &a2_admin_key).is_none(),
        "broken row must not enter verified journal.v1.admin"
    );

    let (a2_leg_ns, a2_leg_key) =
        host_address(AUDIT_INSTANCE, AUDIT_LEGACY_SCHEMA, &2u64.to_be_bytes()).expect("a2 legacy");
    let archived =
        json::parse_value(&store.get(a2_leg_ns, &a2_leg_key).expect("archived")).expect("json");
    assert_eq!(archived["prev_hash"].as_str(), Some("broken-prev-hash"));
}

#[test]
fn retired_prerelease_format_and_counter_overflow_refuse_before_write() {
    // Retired busbar.format1/active refuses UNSUPPORTED.
    let retired_store = FakeStore::new();
    retired_store.put(
        RETIRED_FORMAT_NAMESPACE,
        FORMAT_KEY.to_vec(),
        b"old".to_vec(),
    );
    let err = run(&retired_store, &Inputs::default()).expect_err("retired format must refuse");
    assert_eq!(err.word(), "UNSUPPORTED");

    // Counter exceeding MAX_WHOLE_UNITS refuses BOUNDS before any commit.
    let bounds_store = FakeStore::new();
    bounds_store.put(
        IMPORT_NS.0,
        cells::key(table::METERING, &[Cell::Int(86_400), Cell::Text("vk_1")]),
        cells::value(&[
            Cell::Int(86_400),
            Cell::Text("vk_1"),
            Cell::Text("openai"),
            Cell::Text("gpt-4o"),
            Cell::Text("team-a"),
            Cell::Text("v1"),
            Cell::Int(1),
            Cell::Int(1),
            Cell::Int(i64::MAX), // overflows scale6
            Cell::Int(0),
            Cell::Int(0),
            Cell::Int(0),
        ]),
    );
    put_summary(&bounds_store, table::LAST, &[(table::METERING, 1, 1)]);
    let err = run(&bounds_store, &Inputs::default()).expect_err("overflow must refuse");
    assert_eq!(err.word(), "BOUNDS");
    assert_eq!(
        *bounds_store
            .commits
            .lock()
            .unwrap_or_else(|p| p.into_inner()),
        0
    );
}

#[test]
fn fixed_tag_r0_rows_import_identically() {
    let store = FakeStore::new();
    store.put(
        IMPORT_NS.0,
        cells::key(table::KEY, &[Cell::Text("vk_fixed")]),
        cells::value(&[
            Cell::Text("vk_fixed"),
            Cell::Text("fixed-key"),
            Cell::Null,
            Cell::Text(r#"["default"]"#),
            Cell::Text("{}"),
            Cell::Int(1),
            Cell::Text("binding:vk_fixed:gen9"),
            Cell::Int(1_700_000_000),
            Cell::Int(1_700_000_000),
            Cell::Null,
            Cell::Null,
            Cell::Int(1),
        ]),
    );
    store.put(
        IMPORT_NS.0,
        cells::key(table::USAGE, &[Cell::Text("team-b"), Cell::Int(3600)]),
        cells::value(&[
            Cell::Int(0),
            Cell::Text("team-b"),
            Cell::Int(3600),
            Cell::Int(2),
            Cell::Int(2),
            Cell::Text("gpt-4o"),
            Cell::Int(2),
            Cell::Int(2),
            Cell::Int(50),
            Cell::Int(25),
            Cell::Int(0),
            Cell::Int(0),
        ]),
    );
    put_summary(
        &store,
        table::LAST,
        &[(table::KEY, 1, 1), (table::USAGE, 2, 1)],
    );

    let report = run(&store, &Inputs::default())
        .expect("fixed tags succeed")
        .expect("report");
    assert_eq!(report.keys, 1);
    assert_eq!(report.usage, 1);
    assert!(store.ns_rows(IMPORT_NS.0).is_empty());
}
