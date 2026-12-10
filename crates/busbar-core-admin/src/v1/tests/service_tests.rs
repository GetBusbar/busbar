// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_kernel::config::{HookCfg, HookKind, PromptAccess, UserAccess};

#[path = "usage_adjustment_range.rs"]
mod usage_adjustment_range;

pub(crate) fn hook(kind: HookKind, global: bool) -> HookCfg {
    HookCfg {
        kind,
        plugin: "test-hook".to_string(),
        timeout_ms: 5,
        output_window_bytes: None,
        on_error: Some("weighted".to_string()),
        prompt: PromptAccess::No,
        user: UserAccess::No,
        priority: 0,
        settings: Default::default(),
        on_empty: None,
        global,
        default: false,
        signals: Vec::new(),
        groups: Vec::new(),
        phase: Vec::new(),
        child_dispatch: None,
        expose_message: false,
    }
}

use busbar_kernel::admission::{Inventoried, Judged, Stated};

fn tmp_plugins_dir(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);

    static PROC_TOKEN: std::sync::OnceLock<u128> = std::sync::OnceLock::new();
    let token = PROC_TOKEN.get_or_init(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    });
    let d = std::env::temp_dir().join(format!(
        "busbar-plugin-admin-{}-{token:x}-{n}-{tag}",
        std::process::id(),
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn inspect_rejects_oversized_tarball_before_unpacking() {
    let cap = 64 * 1024;
    let huge = vec![0u8; cap + 1];
    let err = check_inspect_tarball_size(huge.len(), cap as u64).unwrap_err();
    assert!(
        matches!(&err, AdminError::Validation(msg) if msg.contains("byte cap")),
        "got {err:?}"
    );
}

#[test]
fn inspect_reports_the_admissions_verdict_in_the_catalog_vocabulary() {
    for (judged, word) in [
        (
            Judged::Trusted {
                publisher: "acme".into(),
            },
            "trusted",
        ),
        (Judged::Allowed, "unverified"),
        (
            Judged::Rejected {
                reason: "unsigned plugin".into(),
            },
            "rejected",
        ),
    ] {
        let manifest = Stated {
            name: "acme-store-v".into(),
            alias: "v".into(),
            kind: "store".into(),
            version: "1.0.0".into(),
            signature_present: false,
            publisher: "acme".into(),
            abi_version: 3,
            settings_schema: None,
            configuration: None,
        };
        let view = inspect_plugin_view(manifest, judged, |_| true);
        assert_eq!(view["trust"]["verdict"], word, "{word}");
        assert_eq!(view["name"], "acme-store-v");
        assert_eq!(view["kind"], "store");
        assert_eq!(view["restart_required_default"], true);
    }
}

#[test]
fn catalog_preserves_manifest_kinds_and_filters_store_queries() {
    let mut inventory = Vec::new();
    for kind in [
        "store",
        "auth",
        "secret",
        "hook",
        "export",
        "transport",
        "plane",
        "unknown",
    ] {
        inventory.push(Inventoried {
            file: format!("{kind}.tar.gz"),
            stated: Some(Stated {
                name: kind.into(),
                alias: kind.into(),
                kind: kind.into(),
                version: "1.0.0".into(),
                signature_present: false,
                publisher: "acme".into(),
                abi_version: 3,
                settings_schema: None,
                configuration: None,
            }),
            signature: "unsigned (allowed)".into(),
            status: "ready".into(),
        });
    }
    inventory.push(Inventoried {
        file: "corrupt.tar.gz".into(),
        stated: None,
        signature: "-".into(),
        status: "INVALID: invalid manifest".into(),
    });
    let catalog: Vec<_> = inventory.into_iter().map(plugin_inventory_view).collect();
    for kind in [
        "store",
        "auth",
        "secret",
        "hook",
        "export",
        "transport",
        "plane",
        "unknown",
        "corrupt",
    ] {
        let file = format!("{kind}.tar.gz");
        let row = catalog
            .iter()
            .find(|p| p.file.as_deref() == Some(file.as_str()))
            .unwrap();
        let expected = if matches!(kind, "unknown" | "corrupt") {
            "unknown"
        } else {
            kind
        };
        assert_eq!(row.r#type, expected, "{file}");
    }
    for query in ["store", "db"] {
        assert!(matches!(plugin_query(query), Ok(PluginQuery::Store)));
        let mut files: Vec<_> = catalog_rows_of_kind(catalog.clone(), "store")
            .filter_map(|row| row.file)
            .collect();
        files.sort();
        assert_eq!(files, ["store.tar.gz"]);
    }
    for query in ["export", "transport", "plane"] {
        let Ok(PluginQuery::Catalog(kind)) = plugin_query(query) else {
            panic!("missing catalog query {query}");
        };
        assert_eq!(kind, query);
        let rows: Vec<_> = catalog_rows_of_kind(catalog.clone(), kind).collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, query);
    }
}

#[test]
fn linked_catalog_exposes_the_same_schema_and_error_as_inspection() {
    use busbar_contract::plugin_rows::{Row, Trust};
    for text in ["false", "{broken", "{\"type\":\"object\"}"] {
        let row = Row {
            file: "(linked)".into(),
            key: "metrics".into(),
            name: "metrics".into(),
            alias: "metrics".into(),
            kind: "export".into(),
            version: "1.6.0".into(),
            abi_version: 1,
            trust: Trust::Trusted {
                publisher: "busbar".into(),
                first_party: true,
            },
            ephemeral: false,
            provenance: busbar_contract::plugin_rows::Provenance::Bundled,
            needs_prompt: Default::default(),
            needs_user: Default::default(),
            settings_schema: Some(text.into()),
        };
        let listed = operations::linked_plugin_view(row, "export");
        assert!(listed.has_schema);
        assert_eq!(
            listed.schema_url.as_deref(),
            Some("/api/v1/admin/plugins/metrics/schema")
        );
        assert_eq!(listed.file, None);
        assert_eq!(
            listed.trust.as_ref().map(|trust| trust.verdict),
            Some("trusted")
        );
        let (schema, error) = manifest_schema(Some(text));
        assert_eq!(listed.schema_error, error);
        let inspected = inspect_plugin_view(
            Stated {
                name: "metrics".into(),
                alias: "metrics".into(),
                kind: "export".into(),
                version: "1.6.0".into(),
                signature_present: false,
                publisher: "busbar".into(),
                abi_version: 1,
                settings_schema: Some(text.into()),
                configuration: None,
            },
            Judged::Allowed,
            |_| true,
        );
        assert_eq!(inspected["schema"], serde_json::to_value(schema).unwrap());
        assert_eq!(
            inspected["schema_error"],
            serde_json::to_value(error).unwrap()
        );
    }
}

#[test]
fn catalog_projects_each_inventory_row_into_the_catalog_vocabulary() {
    let mut inventory = Vec::new();
    for (file, name, signature, status) in [
        ("a.tar.gz", "acme-store-a", "publisher:acme", "ready"),
        ("b.tar.gz", "acme-store-b", "unsigned (allowed)", "ready"),
        (
            "c.tar.gz",
            "acme-store-c",
            "unsigned",
            "SKIPPED: unsigned plugin",
        ),
    ] {
        inventory.push(Inventoried {
            file: file.into(),
            stated: Some(Stated {
                name: name.into(),
                alias: name.into(),
                kind: "store".into(),
                version: "2.1.0".into(),
                signature_present: false,
                publisher: "acme".into(),
                abi_version: 3,
                settings_schema: None,
                configuration: None,
            }),
            signature: signature.into(),
            status: status.into(),
        });
    }
    inventory.push(Inventoried {
        file: "d.tar.gz".into(),
        stated: None,
        signature: "-".into(),
        status: "INVALID: not a tarball".into(),
    });
    let cat: Vec<_> = inventory.into_iter().map(plugin_inventory_view).collect();
    let row = |file: &str| {
        cat.iter()
            .find(|p| p.target.as_deref() == Some(file))
            .unwrap_or_else(|| panic!("{file} is listed: {cat:?}"))
    };
    assert_eq!(
        row("a.tar.gz").trust.as_ref().map(|trust| trust.verdict),
        Some("trusted")
    );
    assert_eq!(row("a.tar.gz").publisher.as_deref(), Some("acme"));
    assert_eq!(row("a.tar.gz").version.as_deref(), Some("2.1.0"));
    assert_eq!(
        row("b.tar.gz").trust.as_ref().map(|trust| trust.verdict),
        Some("unverified")
    );
    assert_eq!(
        row("c.tar.gz").trust.as_ref().map(|trust| trust.verdict),
        Some("rejected")
    );
    assert_eq!(row("c.tar.gz").valid, Some(false));
    assert!(row("c.tar.gz")
        .error
        .as_deref()
        .is_some_and(|e| e.contains("SKIPPED")));
    assert_eq!(row("d.tar.gz").trust, None);
    assert_eq!(
        row("d.tar.gz").name,
        "d.tar.gz",
        "no manifest: named by its file"
    );
}

#[test]
fn catalog_cache_keeps_only_entries_within_its_ttl() {
    let now = CATALOG_CACHE_TTL_SECS + 10;
    let cases = [
        ("just-inserted", now, true),
        ("fresh", now - CATALOG_CACHE_TTL_SECS + 1, true),
        ("at-ttl", now - CATALOG_CACHE_TTL_SECS, false),
        ("expired", now - CATALOG_CACHE_TTL_SECS - 1, false),
        ("future", now + 1, false),
    ];
    let mut cache: HashMap<_, _> = cases
        .iter()
        .map(|&(dir, inserted_at, _)| {
            (
                std::path::PathBuf::from(dir),
                CatalogCacheEntry {
                    key: 0,
                    rows: Vec::new(),
                    misses: 1,
                    inserted_at,
                },
            )
        })
        .collect();

    prune_catalog_cache(&mut cache, now);
    for (dir, _, keep) in cases {
        assert_eq!(
            cache.contains_key(std::path::Path::new(dir)),
            keep,
            "cache entry {dir}"
        );
    }
}

#[test]
fn admin_usage_breakdown_json_serves_no_token_fields() {
    use crate::v1::contract::UsageBreakdown;
    let b = UsageBreakdown {
        requests: 5,
        spend_micros: 12_345,
        classes: Default::default(),
    };
    let json = serde_json::to_string(&b).unwrap();
    assert_eq!(
        json, r#"{"requests":5,"spend_micros":12345}"#,
        "core serves no token field: counted classes ride in `classes` (D3, D4b)"
    );
}

#[test]
fn plugins_dir_fingerprint_treats_a_missing_dir_as_ok_empty() {
    struct RemoveDir(std::path::PathBuf);
    impl Drop for RemoveDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let dir = RemoveDir(tmp_plugins_dir("fingerprint-missing"));
    let missing = dir.0.join("missing");
    assert!(
        !missing.exists(),
        "precondition: the directory must genuinely not exist"
    );
    let fp = plugins_dir_fingerprint(&missing, &|_| true, 1024)
        .expect("a missing dir must not I/O-error");

    let empty = dir.0.as_path();
    let empty_fp = plugins_dir_fingerprint(empty, &|_| true, 1024)
        .expect("a real empty dir must not I/O-error either");
    assert_eq!(
        fp, empty_fp,
        "a missing dir's fingerprint must equal a real empty dir's fingerprint, not some \
             other Ok value"
    );

    std::fs::write(empty.join("something"), b"x").unwrap();
    let nonempty_fp =
        plugins_dir_fingerprint(empty, &|_| true, 1024).expect("a populated dir must not error");
    assert_ne!(
        fp, nonempty_fp,
        "a populated dir's fingerprint must differ from the empty one"
    );
}

#[test]
fn catalog_fingerprint_tracks_archive_bytes_and_ignores_unrelated_writes() {
    let dir = tmp_plugins_dir("fingerprint-archive-bytes");
    let archive = dir.join("plugin.tar.gz");
    std::fs::write(&archive, b"first").unwrap();
    let before_time = std::fs::metadata(&archive).unwrap().modified().unwrap();
    let fingerprint =
        || plugins_dir_fingerprint(&dir, &|name| name.ends_with(".tar.gz"), 1024).unwrap();
    let before = fingerprint();
    std::fs::write(dir.join("store.db"), b"changed journal").unwrap();
    assert_eq!(fingerprint(), before);
    std::fs::write(&archive, b"other").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&archive)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(before_time))
        .unwrap();
    assert_ne!(
        fingerprint(),
        before,
        "same-size and same-mtime replacement is fresh"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// WASTE-CORE-LIFECYCLE W7: deciding whether the catalog cache still holds must not read and hash
/// every archive. Settled archives are keyed by their stat, so an unchanged directory costs no
/// archive bytes.
#[test]
fn catalog_hit_reads_no_archive_bytes() {
    let dir = tmp_plugins_dir("fingerprint-no-reads");
    for index in 0..5 {
        std::fs::write(dir.join(format!("plugin-{index}.tar.gz")), b"archive").unwrap();
    }
    // Past the window in which a just-written file is still hashed by content.
    std::thread::sleep(std::time::Duration::from_secs(3));
    let reads = || super::operations::ARCHIVE_READS.with(std::cell::Cell::get);
    let fingerprint =
        || plugins_dir_fingerprint(&dir, &|name| name.ends_with(".tar.gz"), 1024).unwrap();
    let first = fingerprint();
    let before = reads();
    assert_eq!(fingerprint(), first);
    assert_eq!(
        reads() - before,
        0,
        "an unchanged plugins dir is fingerprinted without reading archive bytes"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// Path confinement: an archive-named symlink planted in the plugins dir points outside it. The
/// fingerprint must neither stat nor read its target, so the dir fingerprints as if empty.
#[cfg(unix)]
#[test]
fn catalog_fingerprint_never_follows_an_archive_name_that_links_outside() {
    let dir = tmp_plugins_dir("fingerprint-symlink-escape");
    let outside = tmp_plugins_dir("fingerprint-symlink-target");
    std::fs::write(outside.join("secret"), b"secret").unwrap();
    let fingerprint =
        || plugins_dir_fingerprint(&dir, &|name| name.ends_with(".tar.gz"), 1024).unwrap();
    let empty = fingerprint();
    std::os::unix::fs::symlink(outside.join("secret"), dir.join("evil.tar.gz")).unwrap();
    assert_eq!(
        fingerprint(),
        empty,
        "a symlinked archive name is not an archive the plugins dir holds"
    );
    std::fs::remove_dir_all(dir).unwrap();
    std::fs::remove_dir_all(outside).unwrap();
}

#[test]
fn validate_plugin_filename_rejects_each_escape_form_independently() {
    assert!(
        validate_plugin_filename_with("../evil.tar.gz", |file| file.ends_with(".tar.gz")
            || file.ends_with(".tgz"))
        .is_err(),
        "..  alone must reject"
    );
    assert!(
        validate_plugin_filename_with("sub/evil.tar.gz", |file| file.ends_with(".tar.gz")
            || file.ends_with(".tgz"))
        .is_err(),
        "/ alone must reject"
    );
    assert!(
        validate_plugin_filename_with("sub\\evil.tar.gz", |file| file.ends_with(".tar.gz")
            || file.ends_with(".tgz"))
        .is_err(),
        "\\ alone must reject"
    );
    assert!(
        validate_plugin_filename_with("plain.tar.gz", |file| file.ends_with(".tar.gz")
            || file.ends_with(".tgz"))
        .is_ok(),
        "a bare filename with none of the three must be accepted"
    );
}

#[test]
fn validate_plugin_filename_length_boundary_is_exact() {
    let suffix = ".tar.gz";
    let at_cap = "a".repeat(MAX_PLUGIN_FILENAME_LEN - suffix.len()) + suffix;
    assert_eq!(at_cap.len(), MAX_PLUGIN_FILENAME_LEN);
    assert!(
        validate_plugin_filename_with(&at_cap, |file| file.ends_with(".tar.gz")
            || file.ends_with(".tgz"))
        .is_ok(),
        "exactly MAX_PLUGIN_FILENAME_LEN chars must be accepted"
    );
    let over_cap = format!("a{at_cap}");
    assert!(
        validate_plugin_filename_with(&over_cap, |file| file.ends_with(".tar.gz")
            || file.ends_with(".tgz"))
        .is_err(),
        "MAX_PLUGIN_FILENAME_LEN + 1 chars must be rejected"
    );
}

#[test]
fn max_settings_bytes_is_exactly_64_kibibytes() {
    assert_eq!(MAX_SETTINGS_BYTES, 65_536);
    assert_eq!(MAX_SETTINGS_BYTES, 64 * 1024);
}

#[test]
fn max_inspect_schema_json_bytes_is_exactly_256_kibibytes() {
    assert_eq!(MAX_INSPECT_SCHEMA_JSON_BYTES, 262_144);
    assert_eq!(MAX_INSPECT_SCHEMA_JSON_BYTES, 256 * 1024);
}

#[test]
fn build_with_registry_rejects_more_than_one_default_but_allows_exactly_one() {
    let mut one_default = hook(HookKind::Tap, false);
    one_default.default = true;
    let mut registry = HashMap::new();
    registry.insert("a".to_string(), one_default.clone());
    assert!(
        validate_hook_registry(&registry, &[]).is_ok(),
        "exactly one default: true hook must be accepted"
    );

    let mut second_default = hook(HookKind::Tap, false);
    second_default.default = true;
    registry.insert("b".to_string(), second_default);
    assert!(
        validate_hook_registry(&registry, &[]).is_err(),
        "more than one default: true hook must be rejected"
    );
}

#[test]
fn build_with_registry_rejects_a_dangling_global_hook_reference() {
    let mut registry = HashMap::new();
    registry.insert("logger".to_string(), hook(HookKind::Tap, true));

    assert!(
        validate_hook_registry(&registry, &["logger".to_string()]).is_ok(),
        "a global_hooks entry that IS in the registry must be accepted"
    );

    assert!(
        validate_hook_registry(&registry, &["ghost".to_string()]).is_err(),
        "a global_hooks entry naming an unregistered hook must be rejected"
    );
}

#[cfg(test)]
mod dated_rate_card_history {
    use super::*;
    use busbar_kernel::cost::{Author, History, PriceEntryDraft, RateCard};

    const LANE: &str = "m-priced-chat";
    const PROVIDER: &str = "priced-chat";
    const KEY: &str = "vk_payg";

    const TOKENS: u64 = 1_000;
    const DAY: u64 = busbar_kernel::governance::METERING_BUCKET_SECS;

    pub(super) fn card(micro_per_token: f64) -> RateCard {
        RateCard::from_config(
            Some([(
                LANE,
                [
                    (
                        busbar_contract::test_units::UNIT_INPUT,
                        Some((micro_per_token * 1000.0).round() as u64),
                    ),
                    (busbar_contract::test_units::UNIT_OUTPUT, Some(0)),
                    (busbar_contract::test_units::UNIT_CACHE_READ, Some(0)),
                    (busbar_contract::test_units::UNIT_CACHE_WRITE, Some(0)),
                ],
            )]),
            0,
        )
    }

    fn newest_cost() -> busbar_kernel::cost::CostBasis {
        let rates = std::collections::BTreeMap::from([(
            LANE.to_string(),
            busbar_kernel::config::RateEntryCfg::of([
                (busbar_contract::test_units::UNIT_INPUT, 1000),
                (busbar_contract::test_units::UNIT_OUTPUT, 0),
                (busbar_contract::test_units::UNIT_CACHE_READ, 0),
                (busbar_contract::test_units::UNIT_CACHE_WRITE, 0),
            ]),
        )]);
        busbar_kernel::cost::CostBasis::resolve_parts(
            Some(&rates),
            0,
            &std::collections::BTreeMap::new(),
        )
    }

    pub(super) fn source(history: History) -> &'static Arc<History> {
        Box::leak(Box::new(Arc::new(history)))
    }

    pub(super) fn metering_rows(
        rows: &[(u64, u64)],
    ) -> Vec<(u64, busbar_kernel::governance::MeteringRow)> {
        priced_metering_rows(rows.iter().map(|(bucket, era)| (*bucket, *era, "")))
    }

    pub(super) fn priced_metering_rows<'a>(
        rows: impl IntoIterator<Item = (u64, u64, &'a str)>,
    ) -> Vec<(u64, busbar_kernel::governance::MeteringRow)> {
        rows.into_iter()
            .map(|(bucket, priced_from_ms, pricing_version)| {
                (
                    bucket,
                    busbar_kernel::governance::MeteringRow {
                        pricing: None,
                        scale: 0,
                        usage_units: std::collections::BTreeMap::from([(
                            "input".to_string(),
                            i128::from(TOKENS),
                        )]),
                        key_id: KEY.to_string(),
                        lane: LANE.to_string(),
                        provider: PROVIDER.to_string(),
                        requests: 1,
                        billable_requests: 1,
                        key_group_at_use: String::new(),
                        pricing_version: pricing_version.to_string(),
                        priced_from_ms,
                    },
                )
            })
            .collect()
    }

    async fn read(
        rows: Vec<(u64, busbar_kernel::governance::MeteringRow)>,
        src: &'static Arc<History>,
        bucket: u64,
    ) -> UsageView {
        read_as_of(rows, src, bucket, None)
            .await
            .expect("usage read")
    }

    pub(super) async fn read_as_of(
        rows: Vec<(u64, busbar_kernel::governance::MeteringRow)>,
        src: &'static Arc<History>,
        bucket: u64,
        as_of: Option<busbar_kernel::cost::EntryKey>,
    ) -> Result<UsageView, AdminError> {
        let snapshot = as_of
            .map(|key| validated_snapshot(Some(src.as_ref()), key))
            .transpose()?;
        let rows = rows
            .into_iter()
            .filter(|(window, _)| *window == bucket)
            .map(|(_, row)| row)
            .collect();
        super::super::operations::project_usage_rows(
            Arc::new(newest_cost()),
            Some(Arc::clone(src)),
            snapshot,
            UsageWindow {
                start: bucket,
                end: bucket + DAY,
            },
            busbar_kernel::store::now(),
            (rows, HashMap::new(), Vec::new()),
        )
    }

    pub(super) async fn read_no_source_as_of(
        rows: Vec<(u64, busbar_kernel::governance::MeteringRow)>,
        bucket: u64,
        as_of: Option<busbar_kernel::cost::EntryKey>,
    ) -> Result<UsageView, AdminError> {
        let snapshot = as_of.map(|key| validated_snapshot(None, key)).transpose()?;
        let rows = rows
            .into_iter()
            .filter(|(window, _)| *window == bucket)
            .map(|(_, row)| row)
            .collect();
        super::super::operations::project_usage_rows(
            Arc::new(newest_cost()),
            None,
            snapshot,
            UsageWindow {
                start: bucket,
                end: bucket + DAY,
            },
            busbar_kernel::store::now(),
            (rows, HashMap::new(), Vec::new()),
        )
    }

    pub(super) fn windows() -> (u64, u64, u64) {
        let today = busbar_kernel::governance::metering_bucket(busbar_kernel::store::now());
        (today - 3 * DAY, today - 2 * DAY, today - DAY)
    }

    fn payg_then_monthly_then_prepaid(monthly: u64, prepaid: u64) -> History {
        let mut history = History::opening(card(10.0), 0);
        history.append(PriceEntryDraft {
            effective_from: monthly * 1_000,
            effective_until: None,
            rate_card: card(5.0),
            appended_at: monthly * 1_000,
            author: Author::Config { policy_epoch: 1 },
        });
        history.append(PriceEntryDraft {
            effective_from: prepaid * 1_000,
            effective_until: None,
            rate_card: card(1.0),
            appended_at: prepaid * 1_000,
            author: Author::Config { policy_epoch: 2 },
        });
        history
    }

    #[tokio::test]
    async fn each_window_prices_at_the_card_in_force_when_it_was_earned() {
        let (payg, monthly, prepaid) = windows();
        let src = source(payg_then_monthly_then_prepaid(monthly, prepaid));

        let gov = metering_rows(&[
            (payg, 0),
            (monthly, monthly * 1_000),
            (prepaid, prepaid * 1_000),
        ]);

        assert_eq!(
            read(gov.clone(), src, payg).await.total.spend_micros,
            10_000,
            "the PAYG window keeps the card it was earned under (10 x 1_000 tokens)"
        );
        assert_eq!(
            read(gov.clone(), src, monthly).await.total.spend_micros,
            5_000,
            "the month-to-month window prices at 5"
        );
        assert_eq!(
            read(gov, src, prepaid).await.total.spend_micros,
            1_000,
            "the prepaid window prices at 1"
        );
    }

    #[tokio::test]
    async fn old_served_counts_keep_their_config_era_across_a_later_bucket_and_activation() {
        let (old, activated, later) = windows();
        let mut history = History::opening(card(20.0), 0);
        history.append(PriceEntryDraft {
            effective_from: old * 1_000,
            effective_until: None,
            rate_card: card(10.0),
            appended_at: old * 1_000,
            author: Author::Config { policy_epoch: 1 },
        });
        let old_seq = history.head_key().expect("the appended entry has a key");
        history.append(PriceEntryDraft {
            effective_from: activated * 1_000,
            effective_until: None,
            rate_card: card(1.0),
            appended_at: activated * 1_000,
            author: Author::Config { policy_epoch: 2 },
        });
        let src = source(history);
        let old_rows = metering_rows(&[(later, old * 1_000)]);
        let old_read = read(old_rows.clone(), src, later).await;
        assert_eq!(old_read.total.spend_micros, 10_000);
        assert_eq!(old_read.rate_card_version, Some(old_seq.hex()));
        assert_eq!(
            read_as_of(old_rows, src, later, Some(old_seq))
                .await
                .unwrap()
                .total
                .spend_micros,
            10_000,
        );
        let both = metering_rows(&[(later, old * 1_000), (later, activated * 1_000)]);
        let both_read = read(both, src, later).await;
        assert_eq!(
            both_read.total.classes["input"].count,
            busbar_contract::Count::from(TOKENS * 2)
        );
        assert_eq!(both_read.total.spend_micros, 11_000);
    }

    #[tokio::test]
    async fn amendments_reach_old_served_eras_without_enabling_later_config_repricing() {
        let (old, activated, corrected_day) = windows();
        let mut history = History::opening(card(20.0), 0);
        history.append(PriceEntryDraft {
            effective_from: old * 1_000,
            effective_until: None,
            rate_card: card(10.0),
            appended_at: old * 1_000,
            author: Author::Config { policy_epoch: 1 },
        });
        let old_seq = history.head_key().expect("the appended entry has a key");
        history.append(PriceEntryDraft {
            effective_from: activated * 1_000,
            effective_until: None,
            rate_card: card(1.0),
            appended_at: activated * 1_000,
            author: Author::Config { policy_epoch: 2 },
        });
        let activated_seq = history.head_key().expect("the appended entry has a key");
        history.append(PriceEntryDraft {
            effective_from: corrected_day * 1_000,
            effective_until: Some((corrected_day + DAY) * 1_000),
            rate_card: card(5.0),
            appended_at: busbar_kernel::store::now_ms(),
            author: Author::Amend {
                reason_hash: [7; 32],
            },
        });
        let amended_seq = history.head_key().expect("the appended entry has a key");
        let src = source(history);
        let rows = metering_rows(&[(activated, old * 1_000), (corrected_day, old * 1_000)]);
        let before = read_as_of(rows.clone(), src, corrected_day, Some(activated_seq))
            .await
            .unwrap();
        assert_eq!(before.total.spend_micros, 10_000);
        assert_eq!(before.rate_card_version, Some(old_seq.hex()));
        let corrected = read(rows.clone(), src, corrected_day).await;
        assert_eq!(corrected.total.spend_micros, 5_000);
        assert_eq!(corrected.rate_card_version, Some(amended_seq.hex()));
        assert_eq!(read(rows, src, activated).await.total.spend_micros, 10_000);
    }

    #[tokio::test]
    async fn exact_opening_provenance_survives_a_later_config_and_legacy_names_keep_their_reading()
    {
        use busbar_kernel::cost::EntryId;
        const UNKNOWN_ENTRY_ID: &str = "ffffffffffffffffffffffff";
        const LEGACY_NAMED_VERSION: &str = "historical-card";
        let (_old, activated, later) = windows();
        let mut history = History::opening(card(10.0), 0);
        let opening_version = history.entries()[0].id().metering_version();
        history.append(PriceEntryDraft {
            effective_from: activated * 1_000,
            effective_until: None,
            rate_card: card(1.0),
            appended_at: activated * 1_000,
            author: Author::Config { policy_epoch: 1 },
        });
        let activated_seq = history.head_key().expect("the appended entry has a key");
        let activated_version = history.entries()[1].id().metering_version();
        let src = source(history);
        let known = priced_metering_rows([(later, 0, opening_version.as_str())]);
        let view = read(known, src, later).await;
        assert_eq!(view.total.spend_micros, 10_000);
        assert_eq!(view.rate_card_version, Some(src.entries()[0].key().hex()));
        for legacy in ["", LEGACY_NAMED_VERSION] {
            let rows = priced_metering_rows([(later, 0, legacy)]);
            let view = read(rows, src, later).await;
            assert_eq!(view.total.spend_micros, 1_000);
            assert_eq!(view.rate_card_version, Some(activated_seq.hex()));
        }
        let malformed = EntryId::METERING_VERSION_PREFIX;
        let unknown = EntryId::parse_hex(UNKNOWN_ENTRY_ID)
            .unwrap()
            .metering_version();
        for (era, version) in [
            (0, malformed),
            (0, unknown.as_str()),
            (activated * 1_000, opening_version.as_str()),
        ] {
            let rows = priced_metering_rows([(later, era, version)]);
            assert!(matches!(
                read_as_of(rows, src, later, None).await,
                Err(AdminError::Internal)
            ));
        }
        let new_rows =
            priced_metering_rows([(later, activated * 1_000, activated_version.as_str())]);
        assert!(
            matches!(
                read_as_of(new_rows, src, later, Some(src.entries()[0].key())).await,
                Err(AdminError::Internal)
            ),
            "a snapshot cannot price counts whose exact source entry it does not contain"
        );
    }

    #[tokio::test]
    async fn the_usage_response_names_the_rate_card_version_that_priced_it() {
        let (payg, monthly, prepaid) = windows();
        let src = source(payg_then_monthly_then_prepaid(monthly, prepaid));
        let gov = metering_rows(&[
            (payg, 0),
            (monthly, monthly * 1_000),
            (prepaid, prepaid * 1_000),
        ]);
        for (bucket, index) in [(payg, 0), (monthly, 1), (prepaid, 2)] {
            let seq = src.entries()[index].key();
            let live = read(gov.clone(), src, bucket).await;
            assert_eq!(
                live.rate_card_version,
                Some(seq.hex()),
                "the window at {bucket} is priced by history entry {seq}"
            );
            let pinned = read_as_of(gov.clone(), src, bucket, Some(seq))
                .await
                .expect("the named version is a snapshot this history holds");
            assert_eq!(
                pinned.total.spend_micros, live.total.spend_micros,
                "`?as_of=<rate_card_version>` re-derives the figure the version was served beside"
            );
            assert_eq!(pinned.rate_card_version, Some(seq.hex()));
            let wire = serde_json::to_value(&live).expect("a usage view serializes");
            assert_eq!(wire["rate_card_version"], serde_json::json!(seq.hex()));
        }
        let none = read_no_source_as_of(gov, payg, None)
            .await
            .expect("a node with no dated history still reads");
        assert_eq!(none.rate_card_version, None);
        let wire = serde_json::to_value(&none).expect("a usage view serializes");
        assert!(
            wire["rate_card_version"].is_null(),
            "no history: the version is null, never a zero"
        );
    }

    #[tokio::test]
    async fn a_hole_in_the_dated_history_refuses_rather_than_pricing_at_the_current_card() {
        let (payg, monthly, _prepaid) = windows();
        let mut history = History::new();
        history.append(PriceEntryDraft {
            effective_from: monthly * 1_000,
            effective_until: None,
            rate_card: card(5.0),
            appended_at: monthly * 1_000,
            author: Author::Config { policy_epoch: 0 },
        });
        let src = source(history);
        let gov = metering_rows(&[(payg, 0), (monthly, monthly * 1_000)]);

        assert_eq!(
            read(gov.clone(), src, monthly).await.total.spend_micros,
            5_000,
            "the covered window prices at the entry in force (5 x 1_000 tokens)"
        );
        assert!(
            matches!(
                read_as_of(gov, src, payg, None).await,
                Err(AdminError::Internal)
            ),
            "a row no history entry covers must REFUSE the read, never price at the current card"
        );
    }

    #[tokio::test]
    async fn publishing_a_card_leaves_the_window_before_it_byte_identical() {
        let (payg, _, _) = windows();
        let gov = metering_rows(&[(payg, 0)]);

        let before = source(History::opening(card(10.0), 0));

        let mut published = History::opening(card(10.0), 0);
        let now_ms = busbar_kernel::store::now().saturating_mul(1_000);
        published.append(PriceEntryDraft {
            effective_from: now_ms,
            effective_until: None,
            rate_card: card(1.0),
            appended_at: now_ms,
            author: Author::Config { policy_epoch: 1 },
        });
        let after = source(published);

        let bytes = |mut v: serde_json::Value| {
            v["as_of"] = serde_json::json!(0);
            serde_json::to_string(&v).expect("a usage view serializes")
        };
        let a =
            bytes(serde_json::to_value(read(gov.clone(), before, payg).await).expect("serializes"));
        let b = bytes(serde_json::to_value(read(gov, after, payg).await).expect("serializes"));
        assert_eq!(
            a, b,
            "a forward-dated publish must not touch the window before its effective_from"
        );
        assert!(
            a.contains("\"spend_micros\":10000"),
            "and the window is still priced at the card it was earned under: {a}"
        );
    }

    #[tokio::test]
    async fn a_back_dated_correction_reprices_its_window_and_nothing_outside_it() {
        let (payg, monthly, prepaid) = windows();

        let gov = metering_rows(&[(payg, 0), (monthly, 0), (prepaid, 0)]);

        let before = source(History::opening(card(10.0), 0));
        for w in [payg, monthly, prepaid] {
            assert_eq!(
                read(gov.clone(), before, w).await.total.spend_micros,
                10_000,
                "a single-entry history prices every window at the opening card"
            );
        }

        let mut corrected = History::opening(card(10.0), 0);
        corrected.append(PriceEntryDraft {
            effective_from: monthly * 1_000,
            effective_until: Some(prepaid * 1_000),
            rate_card: card(5.0),
            appended_at: busbar_kernel::store::now().saturating_mul(1_000),
            author: Author::Amend {
                reason_hash: [7u8; 32],
            },
        });
        let after = source(corrected);

        assert_eq!(
            read(gov.clone(), after, payg).await.total.spend_micros,
            10_000,
            "OUTSIDE, before effective_from: unmoved"
        );
        assert_eq!(
            read(gov.clone(), after, monthly).await.total.spend_micros,
            5_000,
            "INSIDE [effective_from, effective_until): repriced"
        );
        assert_eq!(
            read(gov, after, prepaid).await.total.spend_micros,
            10_000,
            "OUTSIDE, at and after effective_until: unmoved"
        );
    }

    #[tokio::test]
    async fn a_card_edit_inside_a_day_splits_the_day_and_each_half_keeps_its_own_card() {
        let (_, _, today) = windows();
        let noon = (today + DAY / 2) * 1_000;
        let mut history = History::opening(card(10.0), 0);
        history.append(PriceEntryDraft {
            effective_from: noon,
            effective_until: None,
            rate_card: card(1.0),
            appended_at: noon,
            author: Author::Config { policy_epoch: 1 },
        });
        let src = source(history);

        let gov = metering_rows(&[(today, 0), (today, noon)]);

        let view = read(gov, src, today).await;
        assert_eq!(
            view.total.spend_micros, 11_000,
            "the day is 10 x 1_000 earned before noon plus 1 x 1_000 earned after it — not \
             20_000 (all morning) and not 2_000 (all afternoon)"
        );
        assert_eq!(
            view.total.classes["input"].count,
            busbar_contract::Count::from(2_000u64),
            "and the quantities still roll up whole: splitting the price never splits the counts"
        );
        assert_eq!(
            view.by_member.len(),
            1,
            "the split is a PRICING fact, not an attribution one: one model, one provider, one row \
             in the report"
        );
    }

    #[tokio::test]
    async fn the_usage_response_names_the_newest_entry_it_used_and_null_when_none_priced_a_row() {
        let (_, monthly, today) = windows();
        let noon = (today + DAY / 2) * 1_000;
        let mut history = History::opening(card(10.0), 0);
        history.append(PriceEntryDraft {
            effective_from: noon,
            effective_until: None,
            rate_card: card(1.0),
            appended_at: noon,
            author: Author::Config { policy_epoch: 1 },
        });
        let src = source(history);
        let newest = src.entries()[1].key();
        let gov = metering_rows(&[(today, 0), (today, noon)]);

        let split = read(gov.clone(), src, today).await;
        assert_eq!(
            split.total.spend_micros, 11_000,
            "both history entries priced a row of the day"
        );
        assert_eq!(
            split.rate_card_version,
            Some(newest.hex()),
            "the version is the newest history entry used, not the first"
        );

        let unpriced = read(gov, src, monthly).await;
        assert_eq!(
            unpriced.rate_card_version, None,
            "a read where no row was priced names no version, though a history exists"
        );
        let wire = serde_json::to_value(&unpriced).expect("a usage view serializes");
        assert!(
            wire["rate_card_version"].is_null(),
            "and the wire carries null"
        );
    }
}

#[cfg(test)]
mod usage_as_of {
    use super::dated_rate_card_history::{
        card, metering_rows, priced_metering_rows, read_as_of, source, windows,
    };
    use super::validated_snapshot;
    use busbar_kernel::cost::{Author, History, PriceEntryDraft};

    #[tokio::test]
    async fn an_older_snapshot_is_re_derivable_and_the_publish_moves_neither() {
        let (payg, _, _) = windows();
        let gov = metering_rows(&[(payg, 0)]);
        let mut history = History::opening(card(10.0), 0);
        let now_ms = busbar_kernel::store::now().saturating_mul(1_000);
        history.append(PriceEntryDraft {
            effective_from: now_ms,
            effective_until: None,
            rate_card: card(1.0),
            appended_at: now_ms,
            author: Author::Config { policy_epoch: 1 },
        });
        let src = source(history);

        assert_eq!(
            read_as_of(gov.clone(), src, payg, Some(src.entries()[0].key()))
                .await
                .expect("the opening key exists")
                .total
                .spend_micros,
            10_000,
            "at the opening snapshot the window prices at the opening card"
        );
        assert_eq!(
            read_as_of(gov, src, payg, Some(src.entries()[1].key()))
                .await
                .expect("the head key exists")
                .total
                .spend_micros,
            10_000,
            "and at the head too — the publish is dated after the window it did not touch"
        );
    }

    #[tokio::test]
    async fn a_snapshot_before_a_correction_still_answers_the_old_figure() {
        let (payg, _, _) = windows();
        let gov = metering_rows(&[(payg, 0)]);
        let mut history = History::opening(card(10.0), 0);
        history.append(PriceEntryDraft {
            effective_from: payg.saturating_mul(1_000),
            effective_until: Some(payg.saturating_add(86_400).saturating_mul(1_000)),
            rate_card: card(5.0),
            appended_at: busbar_kernel::store::now().saturating_mul(1_000),
            author: Author::Amend {
                reason_hash: [7u8; 32],
            },
        });
        let src = source(history);

        assert_eq!(
            read_as_of(gov.clone(), src, payg, Some(src.entries()[0].key()))
                .await
                .expect("the opening key exists")
                .total
                .spend_micros,
            10_000,
            "the snapshot taken before the correction re-derives the figure it was cut at"
        );
        assert_eq!(
            read_as_of(gov.clone(), src, payg, Some(src.entries()[1].key()))
                .await
                .expect("the head key exists")
                .total
                .spend_micros,
            5_000,
            "the snapshot that can see the correction reports the corrected figure"
        );
        assert_eq!(
            read_as_of(gov, src, payg, None)
                .await
                .expect("no snapshot named")
                .total
                .spend_micros,
            5_000,
            "and naming no snapshot is the history as it stands, which is the head"
        );
    }

    #[test]
    fn an_unknown_snapshot_key_is_refused_on_either_side_of_known_entries() {
        use busbar_kernel::cost::EntryKey;
        let mut history = History::new();
        for at in [100, 300] {
            history.insert(
                EntryKey::new(at, [1; 8], 0),
                PriceEntryDraft {
                    effective_from: at,
                    effective_until: None,
                    rate_card: card(10.0),
                    appended_at: at,
                    author: Author::Config { policy_epoch: at },
                },
            );
        }
        let src = history;
        for at in [50, 200, 400] {
            let unknown = EntryKey::new(at, [1; 8], 0);
            let err = validated_snapshot(Some(&src), unknown)
                .expect_err("a snapshot key that does not exist is a refusal");
            let crate::v1::contract::AdminError::Validation(msg) = &err else {
                panic!("expected a client-safe validation refusal, got {err:?}");
            };
            assert!(
                msg.contains(&unknown.hex()) && msg.contains("known rate-card history entry"),
                "the refusal must name the unknown key without interpreting its position: {msg}"
            );
        }
    }

    #[test]
    fn a_snapshot_of_a_history_that_does_not_exist_is_refused() {
        let err = validated_snapshot(None, busbar_kernel::cost::EntryKey::new(0, [0; 8], 0))
            .expect_err("there is no snapshot of a history that does not exist");
        let crate::v1::contract::AdminError::Validation(msg) = &err else {
            panic!("expected a client-safe validation refusal, got {err:?}");
        };
        assert!(
            msg.contains("no rate-card history"),
            "the refusal must say WHY there is nothing to snapshot: {msg}"
        );
    }

    #[tokio::test]
    async fn a_saved_keyed_read_replays_after_an_earlier_peer_entry_arrives() {
        use busbar_kernel::cost::EntryKey;
        let (payg, _, _) = windows();
        let wall = payg * 1_000;
        let draft = |at, rate| PriceEntryDraft {
            effective_from: at,
            effective_until: None,
            rate_card: card(rate),
            appended_at: at,
            author: Author::Config { policy_epoch: at },
        };
        let opening = EntryKey::new(100, [1; 8], 0);
        let saved = EntryKey::new(300, [1; 8], 1);
        let late_peer = EntryKey::new(200, [2; 8], 0);
        let mut history = History::new();
        let mut first = draft(0, 20.0);
        first.author = Author::Opening;
        history.insert(opening, first);
        history.insert(saved, draft(300, 10.0));
        let before_source = source(history.clone());
        history.insert(late_peer, draft(200, 2.0));
        let after_source = source(history.clone());
        let correction = EntryKey::new(wall + 1, [2; 8], 1);
        history.insert(
            correction,
            PriceEntryDraft {
                effective_from: wall,
                effective_until: Some(wall + 1),
                appended_at: wall + 1,
                rate_card: card(5.0),
                author: Author::Amend {
                    reason_hash: [7; 32],
                },
            },
        );
        let corrected_source = source(history);
        let version = saved.id().metering_version();
        for gov in [
            metering_rows(&[(payg, 0)]),
            priced_metering_rows([(payg, 300, version.as_str())]),
        ] {
            let before = read_as_of(gov.clone(), before_source, payg, Some(saved))
                .await
                .expect("the saved key is present before peer delivery");
            assert_eq!(before.total.spend_micros, 10_000);
            assert_eq!(before.rate_card_version, Some(saved.hex()));
            assert!(wall > 300, "all three entries cover the row instant");

            let current = read_as_of(gov.clone(), after_source, payg, None)
                .await
                .unwrap();
            assert_eq!(current.total.spend_micros, 10_000);
            let after = read_as_of(gov.clone(), after_source, payg, Some(saved))
                .await
                .expect("late delivery cannot invalidate the saved boundary");
            assert_eq!(after.total.spend_micros, before.total.spend_micros);
            assert_eq!(after.rate_card_version, before.rate_card_version);
            assert_eq!(
                after.total.classes["input"].count,
                before.total.classes["input"].count
            );

            // A later amendment can reprice both legacy and entry-bound rows. The saved
            // boundary must still hide it, even after the earlier peer entry arrived.
            let corrected = read_as_of(gov.clone(), corrected_source, payg, None)
                .await
                .expect("the current read can see the correction");
            assert_eq!(corrected.total.spend_micros, 5_000);
            assert_eq!(corrected.rate_card_version, Some(correction.hex()));
            let replayed = read_as_of(gov, corrected_source, payg, Some(saved))
                .await
                .expect("the saved read still resolves its original price");
            assert_eq!(replayed.total.spend_micros, before.total.spend_micros);
            assert_eq!(replayed.rate_card_version, before.rate_card_version);
            assert_eq!(
                replayed.total.classes["input"].count,
                before.total.classes["input"].count
            );
        }
    }
}

#[test]
fn every_admin_trust_resolution_warns_about_a_malformed_floor() {
    use busbar_kernel::diagnostics::CONFIG_ANTIDOWNGRADE_FLOOR_INVALID;
    #[derive(Clone)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut cfg = busbar_kernel::config::PluginsCfg::default();
    cfg.min_versions.insert("p".into(), "v2".into());
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer = Captured(captured.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        assert_eq!(
            super::operations::resolve_admission(&cfg, None)
                .err()
                .as_deref(),
            Some("no plugin trust policy is installed (the composition root's)")
        );
    });
    let messages = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
    assert!(
        messages.contains(&CONFIG_ANTIDOWNGRADE_FLOOR_INVALID.banner().to_string()),
        "{messages}"
    );
}

/// The diagnostics `usage_refusal` emits for `error`, as the fmt layer prints them.
fn usage_refusal_log(error: &busbar_kernel::cost::MoneyError) -> (AdminError, String) {
    #[derive(Clone)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer = Captured(captured.clone());
    let subscriber = tracing_subscriber::fmt()
        .without_time()
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let refusal = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        usage_refusal("usage.price", error)
    });
    let log = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
    (refusal, log)
}

#[test]
fn an_unpriced_usage_409_logs_no_store_failure() {
    use busbar_kernel::cost::MoneyError;
    let banner = busbar_kernel::diagnostics::ADMIN_STORE_OPERATION_FAILED
        .banner()
        .to_string();
    let (refusal, log) = usage_refusal_log(&MoneyError::ClassUnpriced {
        rate_card_seq: None,
        lane: "lane".into(),
        class: "class".into(),
    });
    assert!(matches!(refusal, AdminError::UnpricedClass { .. }));
    assert!(!log.contains(&banner), "{log}");
    let (refusal, log) = usage_refusal_log(&MoneyError::LaneUnpriced {
        rate_card_seq: None,
        lane: "lane".into(),
    });
    assert!(matches!(refusal, AdminError::UnpricedClass { .. }));
    assert!(!log.contains(&banner), "{log}");
}

#[test]
fn an_internal_usage_refusal_still_logs_the_store_failure() {
    use busbar_kernel::cost::MoneyError;
    let banner = busbar_kernel::diagnostics::ADMIN_STORE_OPERATION_FAILED
        .banner()
        .to_string();
    for error in [
        MoneyError::NoRateCardInForce { at: 1 },
        MoneyError::Overflow,
    ] {
        let (refusal, log) = usage_refusal_log(&error);
        assert!(matches!(refusal, AdminError::Internal));
        assert!(log.contains(&banner), "{log}");
    }
}

#[test]
fn an_admin_view_shows_only_declared_public_setting_values() {
    let public = |module: &str| -> std::collections::BTreeSet<String> {
        match module {
            "stub" => ["url".to_string()].into_iter().collect(),
            _ => std::collections::BTreeSet::new(),
        }
    };
    let mut v = serde_json::json!({
        "store": { "module": "stub", "settings": {
            "url": "https://ledger.internal", "password": "hunter2", "undeclared": "u-value"
        } },
        "other": { "module": "plain", "settings": { "url": "https://plain.internal" } }
    });
    // ACCEPTED DIFFERENCE (coordinator ruling ADM-14 Q2, AGREED.md coordinator entry, the owner's
    // standing guidance): the settings_keys/settings_public projection moved to the
    // {set, secret_ref} position shape of v1/secret_rule.rs; a declared public value is still
    // shown as written, every other key is a position, and no value is ever shown.
    super::redact_settings_bags_with(
        &mut v,
        &busbar_contract::secret_ref::Sugars::default(),
        &public,
    );
    let text = v.to_string();
    for hidden in ["hunter2", "u-value", "https://plain.internal"] {
        assert!(!text.contains(hidden), "`{hidden}` shown: {text}");
    }
    let position = serde_json::json!({ "set": true, "secret_ref": null });
    assert_eq!(
        v["store"]["settings"],
        serde_json::json!({
            "url": "https://ledger.internal",
            "password": position,
            "undeclared": position
        })
    );
    assert_eq!(
        v["other"]["settings"],
        serde_json::json!({ "url": position })
    );
    assert!(v["store"].get("settings_keys").is_none(), "{text}");
    assert!(v["store"].get("settings_public").is_none(), "{text}");
}

#[test]
fn fractional_metering_row_matches_canonical_tally_and_keeps_numeric_json() {
    use busbar_contract::count::Count;
    use busbar_contract::records::MeteringRow;
    use busbar_contract::test_units::UNIT_INPUT;
    use busbar_kernel::cost::{CostBasis, Tally, STANDARD_TIER_BP};
    use std::collections::BTreeMap;
    let cost = CostBasis::resolve_parts(
        Some(&BTreeMap::from([(
            "fractional-model".into(),
            busbar_kernel::config::RateEntryCfg::of([
                (busbar_contract::test_units::UNIT_INPUT, 16000),
                (busbar_contract::test_units::UNIT_OUTPUT, 0),
                (busbar_contract::test_units::UNIT_CACHE_READ, 0),
                (busbar_contract::test_units::UNIT_CACHE_WRITE, 16000),
            ]),
        )])),
        0,
        &BTreeMap::new(),
    );
    let row = MeteringRow {
        pricing: None,
        scale: 6,
        key_id: "fractional-key".into(),
        lane: "fractional-model".into(),
        provider: "fractional-provider".into(),
        requests: 0,
        billable_requests: 0,
        key_group_at_use: String::new(),
        pricing_version: String::new(),
        priced_from_ms: 0,
        usage_units: BTreeMap::from([("input".to_string(), 27_500_000)]),
    };
    let quantity = Count::parse("27.5").unwrap();
    let mut tally = Tally::at_rate_card(cost.rate_card());
    tally
        .row(
            "fractional-model",
            0,
            STANDARD_TIER_BP,
            [(UNIT_INPUT, quantity)],
            Count::ZERO,
        )
        .unwrap();
    let expected = tally.money().unwrap().micros_i64().unwrap();
    assert_eq!(expected, 440);
    let view = super::operations::project_usage_rows(
        Arc::new(cost),
        None,
        None,
        UsageWindow {
            start: 0,
            end: 86_400,
        },
        0,
        (vec![row], HashMap::new(), Vec::new()),
    )
    .unwrap();
    assert_eq!(view.total.classes["input"].count, quantity);
    assert_eq!(view.total.spend_micros, expected);
    assert_eq!(view.by_key[0].usage.classes["input"].count, quantity);
    assert_eq!(view.by_member[0].usage.spend_micros, expected);
    assert_eq!(
        serde_json::to_string(&view.total.classes["input"].count).unwrap(),
        "27.5"
    );
}

#[test]
fn submicro_metering_rows_project_once_per_final_usage_view() {
    use busbar_contract::count::Count;
    use busbar_contract::records::MeteringRow;
    use busbar_contract::test_units::UNIT_INPUT;
    use busbar_kernel::cost::{CostBasis, History, Tally, STANDARD_TIER_BP};
    use std::collections::BTreeMap;
    let cost = Arc::new(CostBasis::resolve_parts(
        Some(&BTreeMap::from([(
            "fractional-model".into(),
            busbar_kernel::config::RateEntryCfg::of([
                (busbar_contract::test_units::UNIT_INPUT, 16000),
                (busbar_contract::test_units::UNIT_OUTPUT, 0),
                (busbar_contract::test_units::UNIT_CACHE_READ, 0),
                (busbar_contract::test_units::UNIT_CACHE_WRITE, 16000),
            ]),
        )])),
        0,
        &BTreeMap::new(),
    ));
    let history = Arc::new(History::opening(cost.rate_card().clone(), 0));
    let row = |key: String, micros: i128| MeteringRow {
        pricing: None,
        scale: 6,
        key_id: key,
        lane: "fractional-model".into(),
        provider: "fractional-provider".into(),
        requests: 0,
        billable_requests: 0,
        key_group_at_use: String::new(),
        pricing_version: String::new(),
        priced_from_ms: 0,
        usage_units: BTreeMap::from([("input".to_string(), micros)]),
    };
    for dated in [None, Some(history)] {
        for quantity in [31_250, 1_000_000] {
            let rows = vec![row("key".into(), quantity), row("key".into(), quantity)];
            let mut tally = Tally::at_rate_card(cost.rate_card());
            for r in &rows {
                tally
                    .row(
                        "fractional-model",
                        0,
                        STANDARD_TIER_BP,
                        [(UNIT_INPUT, Count::from_micros(r.usage_units[UNIT_INPUT]))],
                        Count::ZERO,
                    )
                    .unwrap();
            }
            let expected = tally.money().unwrap().micros_i64().unwrap();
            assert_eq!(expected, if quantity == 31_250 { 1 } else { 32 });
            let view = super::operations::project_usage_rows(
                Arc::clone(&cost),
                dated.clone(),
                None,
                UsageWindow {
                    start: 0,
                    end: 86_400,
                },
                0,
                (rows, HashMap::new(), Vec::new()),
            )
            .unwrap();
            assert_eq!(view.total.spend_micros, expected);
            assert_eq!(view.by_member[0].usage.spend_micros, expected);
            assert_eq!(view.by_key[0].usage.spend_micros, expected);
        }
        let mut rows: Vec<_> = (0..1000)
            .map(|i| row(format!("key-{i}"), 1_000_000))
            .collect();
        rows.extend([row("tail-a".into(), 31_250), row("tail-b".into(), 31_250)]);
        let view = super::operations::project_usage_rows(
            Arc::clone(&cost),
            dated,
            None,
            UsageWindow {
                start: 0,
                end: 86_400,
            },
            0,
            (rows, HashMap::new(), Vec::new()),
        )
        .unwrap();
        assert!(view.by_key_truncated);
        assert_eq!(view.total.spend_micros, 16_001);
        assert_eq!(view.by_member[0].usage.spend_micros, 16_001);
        assert_eq!(view.others.unwrap().spend_micros, 1);
    }
}

#[test]
fn plugin_configuration_inspection_suppresses_refused_declarations() {
    let manifest = Stated {
        name: "fixture-plane".into(),
        alias: "fixture-plane".into(),
        kind: "plane".into(),
        version: "1.6.0".into(),
        signature_present: false,
        publisher: "fixture".into(),
        abi_version: 1,
        settings_schema: None,
        configuration: Some(busbar_kernel::admission::ConfigurationDeclaration {
            valid: true,
            sections: vec![(
                "fixture-root".into(),
                busbar_contract::plugin_settings::sugar_words::SECTION_DECLARING,
            )],
            claims: Vec::new(),
        }),
    };
    let accepted = inspect_plugin_view(manifest.clone(), Judged::Allowed, |_| true);
    assert_eq!(
        accepted["configuration"]["root_keys"],
        serde_json::json!(["fixture-root"])
    );
    let refused = inspect_plugin_view(
        manifest,
        Judged::Rejected {
            reason: "fixture refusal".into(),
        },
        |_| true,
    );
    assert_eq!(
        refused["configuration"]["declaration_availability"],
        "unavailable"
    );
    assert_eq!(refused["configuration"]["root_keys"], serde_json::json!([]));
    assert_eq!(refused["configuration"]["sections"], serde_json::json!([]));
}

#[test]
fn plugin_configuration_corrupt_and_unknown_inventory_have_no_store_ownership() {
    for stated in [
        None,
        Some(Stated {
            name: "unknown-kind".into(),
            alias: "unknown-kind".into(),
            kind: "unknown".into(),
            version: "1.6.0".into(),
            signature_present: false,
            publisher: "fixture".into(),
            abi_version: 1,
            settings_schema: None,
            configuration: None,
        }),
    ] {
        let row = plugin_inventory_view(Inventoried {
            file: "broken.tar.gz".into(),
            stated,
            signature: "-".into(),
            status: "INVALID: fixture".into(),
        });
        assert_eq!(row.r#type, "unknown");
        let configuration = row.configuration.as_ref().unwrap();
        assert!(configuration.root_keys.is_empty());
        assert_eq!(configuration.root_source, "unavailable");
        assert_eq!(configuration.declaration_availability, "unavailable");
        assert_eq!(catalog_rows_of_kind(vec![row], "store").count(), 0);
    }
}

#[test]
fn full_range_free_usage_projects_all_classes_and_exact_inverse() {
    use busbar_contract::{records::MeteringRow, Count};
    use busbar_kernel::cost::CostBasis;
    use busbar_kernel::governance::UsageAdjustment;
    use std::collections::BTreeMap;

    let cost = Arc::new(CostBasis::resolve_parts(
        Some(&BTreeMap::from([(
            "wide-model".into(),
            busbar_kernel::config::RateEntryCfg::of([
                (busbar_contract::test_units::UNIT_INPUT, 0),
                (busbar_contract::test_units::UNIT_OUTPUT, 0),
                (busbar_contract::test_units::UNIT_CACHE_READ, 0),
                (busbar_contract::test_units::UNIT_CACHE_WRITE, 0),
                ("seconds", 0),
            ]),
        )])),
        0,
        &BTreeMap::new(),
    ));
    for decimal in [
        "9007199254740993.000001",
        "170141183460469231731687303715884.105727",
    ] {
        let quantity = Count::parse(decimal).unwrap();
        let row = MeteringRow {
            pricing: None,
            scale: 6,
            key_id: "wide-key".into(),
            lane: "wide-model".into(),
            provider: "wide-provider".into(),
            requests: 0,
            billable_requests: 0,
            key_group_at_use: String::new(),
            pricing_version: String::new(),
            priced_from_ms: 0,
            usage_units: Default::default(),
        };
        let adjustment = |delta| UsageAdjustment {
            key_id: row.key_id.clone(),
            lane: row.lane.clone(),
            era: 0,
            entry_id: None,
            delta: BTreeMap::from([("input".into(), delta), ("seconds".into(), delta)]),
        };
        let project = |adjustments| {
            super::operations::project_usage_rows_exact(
                Arc::clone(&cost),
                None,
                None,
                UsageWindow {
                    start: 0,
                    end: 86_400,
                },
                0,
                (vec![row.clone()], HashMap::new(), adjustments),
            )
            .unwrap()
        };
        let view = project(vec![adjustment(quantity)]);
        for usage in [&view.total, &view.by_member[0].usage, &view.by_key[0].usage] {
            assert_eq!(usage.classes["input"].count, quantity);
            assert_eq!(
                usage.classes.len(),
                2,
                "the legacy input column is served as the class `input` beside `seconds`"
            );
            assert_eq!(usage.classes["input"].count, quantity);
            assert_eq!(usage.classes["input"].cost, 0);
            assert_eq!(usage.classes["seconds"].count, quantity);
            assert_eq!(usage.classes["seconds"].cost, 0);
            assert_eq!(usage.spend_micros, 0);
            let wire = serde_json::to_value(usage).unwrap();
            assert!(
                wire.get("tokens_input").is_none(),
                "no token field on the wire: {wire}"
            );
            assert_eq!(
                serde_json::to_string(&usage.classes["input"].count).unwrap(),
                decimal
            );
            assert_eq!(
                serde_json::to_string(&usage.classes["seconds"].count).unwrap(),
                decimal
            );
        }
        let restored = project(vec![
            adjustment(quantity),
            adjustment(Count::from_micros(-quantity.micros())),
        ]);
        for usage in [
            &restored.total,
            &restored.by_member[0].usage,
            &restored.by_key[0].usage,
        ] {
            assert_eq!(
                usage
                    .classes
                    .get("input")
                    .map_or(Count::ZERO, |class| class.count),
                Count::ZERO
            );
            assert!(usage.classes.is_empty());
            assert!(serde_json::to_value(usage)
                .unwrap()
                .get("classes")
                .is_none());
            assert_eq!(usage.spend_micros, 0);
        }
    }
}

static CLASS_PARENT_PLANE: busbar_kernel::plane_driver::registry::PlaneDecl =
    busbar_kernel::plane_driver::registry::PlaneDecl {
        declaration: busbar_kernel::plane_driver::registry::PlaneDeclaration {
            key: "class-parent-plane",
            fallback: true,
            config_section: "streams",
            scope_kinds: &[],
            subject_noun: "stream",
            admin_noun: "stream",
            audit_kind: "stream",
            signing_domain: None,
            signing_kid_prefix: None,
            owned_config_sections: &[],
            price_optional: &[],
            billable_classes: &[
                busbar_kernel::plane_driver::registry::BillableClass {
                    class: "input",
                    family: "token",
                },
                busbar_kernel::plane_driver::registry::BillableClass {
                    class: "part_a",
                    family: "token",
                },
                busbar_kernel::plane_driver::registry::BillableClass {
                    class: "part_b",
                    family: "token",
                },
                busbar_kernel::plane_driver::registry::BillableClass {
                    class: "batch",
                    family: "token",
                },
            ],
            class_parents: &[
                busbar_contract::plane::ClassParent {
                    child: "part_a",
                    parent: "batch",
                },
                busbar_contract::plane::ClassParent {
                    child: "part_b",
                    parent: "batch",
                },
                busbar_contract::plane::ClassParent {
                    child: "batch",
                    parent: "input",
                },
            ],
            fee_units: &[],
            metric_families: &[],
            record_kinds: &[],
            required_config_sections: &[],
            trust_keys: &[],
            served_op_classes: &[],
            record_attributes: &[],
            caller_credential_refusal: None,
            metric_labels: &[],
            member_paths: &[],
            member_set_paths: &[],
            words: busbar_contract::member_set::MemberSetWords::CORE,
            want_keys: &[],
        },
        wire_format_names: |_| &[],
        provider_protocols: |_| &[],
        claims: |_| Vec::new(),
        admission: |_| None,
        build: |_, _| None,
        routes: None,
        openapi: None,
        hydrate: None,
        start: None,
        config_validate: None,
        named_def_list: None,
        named_def_get: None,
        registry_contains: None,
        openapi_schemas: None,
        on_swap: None,
        parse_section: None,
        parse_endpoint: None,
        lower_endpoint: None,
        build_runtime: None,
        viewer: None,
        retain_verify_gates: None,
        default_section: None,
        door: None,
    };

#[test]
fn class_parent_export_projects_counts_after_disjoint_pricing() {
    const CHILD: &str = "BUSBAR_CLASS_PARENT_EXPORT";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::class_parent_export_projects_counts_after_disjoint_pricing"
        );
        let (_, name) = full.split_once("::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    busbar_kernel::plane_driver::registry::publish_planes(&[&CLASS_PARENT_PLANE]);
    use busbar_contract::{count::Count, records::MeteringRow};
    use std::collections::BTreeMap;
    let cost = busbar_kernel::cost::CostBasis::resolve_parts(
        Some(&BTreeMap::from([(
            "subject".into(),
            busbar_kernel::config::RateEntryCfg {
                // input at 1000 micro-units, output and cache_read at 0, cache_write at the input rate.
                units: BTreeMap::from([
                    (
                        busbar_contract::test_units::UNIT_INPUT.into(),
                        serde_json::from_value(serde_json::json!(1000)).unwrap(),
                    ),
                    (
                        busbar_contract::test_units::UNIT_OUTPUT.into(),
                        serde_json::from_value(serde_json::json!(0)).unwrap(),
                    ),
                    (
                        busbar_contract::test_units::UNIT_CACHE_READ.into(),
                        serde_json::from_value(serde_json::json!(0)).unwrap(),
                    ),
                    (
                        busbar_contract::test_units::UNIT_CACHE_WRITE.into(),
                        serde_json::from_value(serde_json::json!(1000)).unwrap(),
                    ),
                    (
                        "part_a".into(),
                        serde_json::from_value(serde_json::json!(2)).unwrap(),
                    ),
                    (
                        "part_b".into(),
                        serde_json::from_value(serde_json::json!(5)).unwrap(),
                    ),
                ]),
            },
        )])),
        0,
        &BTreeMap::new(),
    );
    let cost = Arc::new(cost);
    let row = MeteringRow {
        pricing: None,
        scale: 0,
        key_id: "key".into(),
        lane: "subject".into(),
        provider: "source".into(),
        requests: 0,
        billable_requests: 0,
        key_group_at_use: String::new(),
        pricing_version: String::new(),
        priced_from_ms: 0,
        usage_units: BTreeMap::from([("part_a".into(), 3), ("part_b".into(), 4)]),
    };
    let view = super::operations::project_usage_rows(
        Arc::clone(&cost),
        None,
        None,
        UsageWindow {
            start: 0,
            end: 86400,
        },
        0,
        (vec![row.clone()], HashMap::new(), Vec::new()),
    )
    .unwrap();
    // The breakdown carries the raw classes only; the declared parent is the read-time view over
    // them, derived by the one kernel reader the projection used.
    let parent = |usage: &crate::v1::contract::UsageBreakdown| {
        let raw: BTreeMap<String, Count> = usage
            .classes
            .iter()
            .map(|(class, usage)| (class.clone(), usage.count))
            .collect();
        busbar_kernel::governance::class_total(&super::row_lane("subject", "source"), &raw, "input")
            .unwrap()
    };
    assert_eq!(parent(&view.total), Count::from_integer(7).unwrap());
    assert_eq!(
        view.total.spend_micros, 26,
        "parent's high price never charges derived children"
    );
    assert_eq!(parent(&view.by_member[0].usage), parent(&view.total));
    assert_eq!(view.by_key[0].usage.spend_micros, 26);
    // Original and later raw rows keep their own dated rates while parent counts add once.
    use busbar_kernel::cost::{Author, History, PriceEntryDraft};
    let mut history = History::opening(cost.rate_card().clone(), 0);
    let mut first = row.clone();
    first.pricing_version = history.entries()[0].id().metering_version();
    let newer = busbar_kernel::cost::CostBasis::resolve_parts(
        Some(&BTreeMap::from([(
            "subject".into(),
            busbar_kernel::config::RateEntryCfg {
                // input at 1000 micro-units, output and cache_read at 0, cache_write at the input rate.
                units: BTreeMap::from([
                    (
                        busbar_contract::test_units::UNIT_INPUT.into(),
                        serde_json::from_value(serde_json::json!(1000)).unwrap(),
                    ),
                    (
                        busbar_contract::test_units::UNIT_OUTPUT.into(),
                        serde_json::from_value(serde_json::json!(0)).unwrap(),
                    ),
                    (
                        busbar_contract::test_units::UNIT_CACHE_READ.into(),
                        serde_json::from_value(serde_json::json!(0)).unwrap(),
                    ),
                    (
                        busbar_contract::test_units::UNIT_CACHE_WRITE.into(),
                        serde_json::from_value(serde_json::json!(1000)).unwrap(),
                    ),
                    (
                        "part_a".into(),
                        serde_json::from_value(serde_json::json!(3)).unwrap(),
                    ),
                    (
                        "part_b".into(),
                        serde_json::from_value(serde_json::json!(7)).unwrap(),
                    ),
                ]),
            },
        )])),
        0,
        &BTreeMap::new(),
    );
    history.append(PriceEntryDraft {
        effective_from: 1000,
        effective_until: None,
        rate_card: newer.rate_card().clone(),
        appended_at: 1000,
        author: Author::Config { policy_epoch: 1 },
    });
    let mut second = row;
    second.priced_from_ms = 1000;
    second.pricing_version = history.entries()[1].id().metering_version();
    let dated = super::operations::project_usage_rows(
        Arc::new(newer),
        Some(Arc::new(history)),
        None,
        UsageWindow {
            start: 0,
            end: 86400,
        },
        2,
        (vec![first, second], HashMap::new(), Vec::new()),
    )
    .unwrap();
    assert_eq!(parent(&dated.total), Count::from_integer(14).unwrap());
    assert_eq!(dated.total.spend_micros, 26 + 37);
}

#[test]
fn observation_export_merges_once_and_preserves_original_accounting() {
    use busbar_contract::{count::Count, records::MeteringRow};
    use busbar_kernel::{cost::CostBasis, persistence::observations::DatedRecord};
    use std::collections::BTreeMap;
    let cost = |rate| {
        Arc::new(CostBasis::resolve_parts(
            Some(&BTreeMap::from([(
                "ordinary".into(),
                busbar_kernel::config::RateEntryCfg::of([
                    (busbar_contract::test_units::UNIT_INPUT, rate),
                    (busbar_contract::test_units::UNIT_OUTPUT, 0),
                    (busbar_contract::test_units::UNIT_CACHE_READ, 0),
                    (busbar_contract::test_units::UNIT_CACHE_WRITE, rate),
                ]),
            )])),
            0,
            &BTreeMap::new(),
        ))
    };
    let ordinary = MeteringRow {
        pricing: None,
        scale: 6,
        key_id: "key".into(),
        lane: "ordinary".into(),
        provider: "source".into(),
        requests: 5,
        billable_requests: 0,
        key_group_at_use: "old-group".into(),
        pricing_version: String::new(),
        priced_from_ms: 0,
        usage_units: BTreeMap::from([("input".to_string(), 3_000_000)]),
    };
    let observation = DatedRecord {
        principal: "key".into(),
        group: "old-group".into(),
        instance: "instance".into(),
        destination: "source".into(),
        accounting_namespace: "account".into(),
        serving_subject: "original".into(),
        rated_subject: "leaf".into(),
        rate_time: 100,
        classes: BTreeMap::from([(0, "input".into())]),
        rates_nanos: BTreeMap::from([(0, 2000)]),
        counts: BTreeMap::from([(0, Count::from_integer(10).unwrap())]),
        spent_nanos: 20_000,
    };
    let mut outside = observation.clone();
    outside.rate_time = 86_400;
    outside.spent_nanos = 999_000;
    let read = |cost, records| {
        super::operations::project_usage_rows_with_observations(
            cost,
            None,
            None,
            UsageWindow {
                start: 0,
                end: 86_400,
            },
            200,
            (vec![ordinary.clone()], HashMap::new(), Vec::new()),
            records,
        )
        .unwrap()
    };
    let first = read(cost(5_000), vec![observation.clone(), outside]);
    assert_eq!(
        first.total.requests, 5,
        "observations add no gateway requests"
    );
    assert_eq!(
        first.total.classes["input"].count,
        Count::from_integer(13).unwrap()
    );
    assert_eq!(first.total.spend_micros, 35);
    assert_eq!(first.by_key[0].usage.spend_micros, 35);
    assert_eq!(first.observations.len(), 1);
    assert_eq!(first.observations[0].serving_subject, "original");
    assert_eq!(first.observations[0].rated_subject, "leaf");
    assert_eq!(first.observations[0].group, "old-group");
    assert_eq!(first.observations[0].spend_micros, "20");
    assert_eq!(first.observations[0].counts["input"], "10");
    let again = read(cost(5_000), vec![observation.clone()]);
    assert_eq!(
        serde_json::to_value(&first).unwrap(),
        serde_json::to_value(&again).unwrap(),
        "a repeated read never adds settlement again"
    );
    let repriced = read(cost(99_000), vec![observation.clone()]);
    assert_eq!(
        repriced.total.spend_micros,
        297 + 20,
        "only ordinary rows use the current card"
    );
    let mut corrected = observation;
    corrected.counts.insert(0, Count::parse("6.0005").unwrap());
    corrected.spent_nanos = 12_001;
    let after = read(cost(5_000), vec![corrected]);
    assert_eq!(
        after.total.classes["input"].count,
        Count::parse("9.0005").unwrap()
    );
    assert_eq!(after.observations[0].spend_micros, "12.001");
    assert_eq!(
        after.total.spend_micros, 27,
        "a corrected authoritative total replaces the old total"
    );
}

#[test]
fn observation_export_detail_preserves_decimal_strings_above_js_integer_range() {
    use busbar_contract::count::Count;
    use busbar_kernel::{cost::CostBasis, persistence::observations::DatedRecord};
    use std::collections::BTreeMap;
    let exact = "9007199254740993.000001";
    let record = DatedRecord {
        principal: "key".into(),
        group: String::new(),
        instance: "instance".into(),
        destination: "source".into(),
        accounting_namespace: "account".into(),
        serving_subject: "original".into(),
        rated_subject: "leaf".into(),
        rate_time: 100,
        classes: BTreeMap::from([(0, "input".into())]),
        rates_nanos: BTreeMap::from([(0, 0)]),
        counts: BTreeMap::from([(0, Count::parse(exact).unwrap())]),
        spent_nanos: 0,
    };
    let view = super::operations::project_usage_rows_with_observations(
        Arc::new(CostBasis::resolve_parts(None, 0, &BTreeMap::new())),
        None,
        None,
        UsageWindow {
            start: 0,
            end: 86_400,
        },
        200,
        (vec![], HashMap::new(), Vec::new()),
        vec![record],
    )
    .unwrap();
    let wire = serde_json::to_value(view).unwrap();
    assert_eq!(wire["observations"][0]["counts"]["input"], exact);
    assert_eq!(wire["observations"][0]["accounting_time"], "100");
    assert_eq!(wire["observations"][0]["spend_micros"], "0");
}

/// G24 (SECRET-SHORTHAND-BOOT §3.12): a reload-class read whose phase 1 cannot have the plugin
/// scan gate within its bound (another scan holds it past 5 s) is refused as the retryable
/// `Unavailable`, before its directory is read and before anything changed.
#[tokio::test(start_paused = true)]
async fn a_reload_class_read_behind_a_held_scan_gate_is_unavailable() {
    let held = CATALOG_SCAN_GATE.lock().await;
    let plugins = busbar_kernel::config::PluginsCfg {
        enabled: true,
        dir: std::env::temp_dir()
            .join("busbar-ssb-g24-must-not-be-scanned")
            .to_string_lossy()
            .into_owned(),
        ..Default::default()
    };
    let refused = read_grammar(
        std::sync::Arc::new(busbar_kernel::appbuild::AcceptAll),
        plugins,
        Vec::new(),
        busbar_kernel::config::grammar::Fetch::None,
        "config.reload",
    )
    .await;
    assert!(
        matches!(refused, Err(AdminError::Unavailable(_))),
        "a held scan gate answers the retryable Unavailable"
    );
    drop(held);
}

/// #359 SEC-L9 (DES-359 r3): a catalog scan answers only one directory state. A swap between the
/// before and after fingerprint reads retries the scan once; a settled retry answers its rows.
#[test]
fn a_catalog_swap_between_fingerprint_reads_retries_once() {
    let mut reads = [2u64, 2].into_iter();
    let mut scans = 0;
    let (rows, settled) = consistent_scan(
        1,
        || Ok(reads.next().expect("two fingerprint reads")),
        || {
            scans += 1;
            scans
        },
    )
    .expect("the retry settles");
    assert_eq!(scans, 2, "one retry after the swap");
    assert_eq!(rows, 2, "the answer is the retry's scan, not the torn one");
    assert_eq!(settled, Some(2));
}

/// #359 SEC-L9: a second swap answers 409, never a torn catalog.
#[test]
fn a_second_catalog_swap_answers_conflict() {
    let mut reads = [2u64, 3].into_iter();
    let mut scans = 0;
    let refused = consistent_scan(
        1,
        || Ok(reads.next().expect("two fingerprint reads")),
        || scans += 1,
    );
    assert!(matches!(refused, Err(AdminError::Conflict(_))));
    assert_eq!(scans, 2, "exactly one retry");
}

/// #359 SEC-L9: an unchanged directory scans once and settles on its fingerprint; an unreadable
/// after-read returns the rows unsettled (uncached), as before.
#[test]
fn a_stable_catalog_scans_once() {
    let mut scans = 0;
    let (_, settled) = consistent_scan(7, || Ok(7), || scans += 1).unwrap();
    assert_eq!((scans, settled), (1, Some(7)));
    let (_, unproven) =
        consistent_scan(7, || Err(std::io::Error::other("unreadable")), || ()).unwrap();
    assert_eq!(unproven, None);
}

/// GATE-R44: an archive written just before a catalog read is fingerprinted by content (it is in
/// the racy window); a scan that outlasts the window must not see that same, unchanged archive as
/// a directory change (keyed by stat on the after-read). The read scans once, settles on its
/// before-fingerprint (so it is cached), and never answers 409. A real rewrite during the read
/// still changes the fingerprint.
#[test]
fn a_fresh_archive_aging_past_the_racy_window_mid_scan_is_one_directory_state() {
    let dir = tmp_plugins_dir("fingerprint-racy-aging");
    let archive = dir.join("plugin.tar.gz");
    std::fs::write(&archive, b"archive").unwrap();
    let is_tarball = |name: &str| name.ends_with(".tar.gz");
    // The read judges the racy window at one clock reading, as the catalog read does.
    let reference = busbar_kernel::store::now();
    let fingerprint = || plugins_dir_fingerprint_at(&dir, &is_tarball, 1024, reference);
    let before = fingerprint().unwrap();
    let mut scans = 0;
    let (_, settled) = consistent_scan(before, fingerprint, || {
        scans += 1;
        // The scan outlasts the window in which the just-written archive is hashed by content.
        std::thread::sleep(FINGERPRINT_RACY_WINDOW + std::time::Duration::from_millis(500));
    })
    .expect("an unchanged plugins dir never answers 409");
    assert_eq!(
        scans, 1,
        "an archive ageing past the racy window is not a directory change"
    );
    assert_eq!(
        settled,
        Some(before),
        "the read settles on its before-fingerprint"
    );
    let modified = std::fs::metadata(&archive).unwrap().modified().unwrap();
    std::fs::write(&archive, b"rewrite").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&archive)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(modified))
        .unwrap();
    assert_ne!(
        fingerprint().unwrap(),
        before,
        "a same-size, same-mtime rewrite during the read is still a change"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

/// DES-NATIVE-HOOKS-PARITY r3 B.2(2), B.4(3-4): a hook write's refused candidate answers the edited
/// hook's own refused open as `hook_no_ack` with the hook's words, another instance's refused open
/// as `config_candidate_refused` naming that instance (never the edited hook), and any other
/// refusal of the candidate as `config_candidate_refused`, cause `candidate_invalid`.
#[test]
fn a_hook_writes_refused_candidate_names_whose_open_refused_it() {
    use busbar_kernel::config::open_refusal::line;
    let refused = |text: String| AdminError::Validation(text);
    let own = refused(line("hook", "cell", "serving hook 3: config 5: bad url"));
    match hook_candidate_refusal(Some("cell"), own) {
        AdminError::PluginText { cond, text, .. } => {
            assert_eq!(cond, crate::v1::contract::taxonomy::Cond::HookNoAck);
            assert_eq!(text.as_deref(), Some("serving hook 3: config 5: bad url"));
        }
        other => panic!("the edited hook's refused open is hook_no_ack: {other:?}"),
    }

    let other = refused(line("hook", "ranker", "serving hook 4: failed 9: down"));
    match hook_candidate_refusal(Some("cell"), other) {
        AdminError::CandidateRefused { cause, detail } => {
            assert_eq!(cause, "instance_open_failed");
            assert_eq!(detail, "hook `ranker`: serving hook 4: failed 9: down");
        }
        other => panic!("another hook's refused open is config_candidate_refused: {other:?}"),
    }
    let deleted = refused(line("hook", "cell", "serving hook 3: failed 1: x"));
    assert!(
        matches!(
            hook_candidate_refusal(None, deleted),
            AdminError::CandidateRefused {
                cause: "instance_open_failed",
                ..
            }
        ),
        "a delete opens nothing of its own: any open refused is another instance's"
    );

    match hook_candidate_refusal(Some("cell"), refused("config errors:\n  - x".into())) {
        AdminError::CandidateRefused { cause, detail } => {
            assert_eq!(cause, "candidate_invalid");
            assert_eq!(detail, "config errors:\n  - x");
        }
        other => panic!("a refused build is candidate_invalid: {other:?}"),
    }
    assert!(matches!(
        hook_candidate_refusal(Some("cell"), AdminError::Internal),
        AdminError::Internal
    ));
}

/// R12-ZEROFEE (reviewer 1 09:18, CHANGE c2): "priced at zero" is a READ-time fact. The admission
/// files every fee unit it keeps on its plane's fee lane (`"<plane>\u{1f}"`, member ""); the usage
/// view omits a fee-lane class the row's own era prices at zero, and a fee row left empty.
#[cfg(test)]
mod zero_priced_fee_rows {
    use super::*;
    use busbar_kernel::cost::{CostBasis, PlaneFees, PLANE_LANE_SEP};
    use std::collections::BTreeMap;

    const KEY: &str = "vk_fee_rows";
    /// One whole count at the metering rows' micro scale.
    const ONE: i128 = 1_000_000;
    /// One minor unit (a cent) of fee, in the view's micro-units.
    const CENT_MICROS: i64 = 10_000;

    /// A plane's fee-lane row as the admission's last participant files it: lane `"<plane>\u{1f}"`
    /// (member ""), provider the plane, no request, the kept fee units as classes.
    pub(super) fn fee_row(
        plane: &str,
        units: &[(&str, i128)],
        priced_from_ms: u64,
    ) -> busbar_kernel::governance::MeteringRow {
        busbar_kernel::governance::MeteringRow {
            pricing: None,
            scale: 6,
            key_id: KEY.into(),
            lane: format!("{plane}{PLANE_LANE_SEP}"),
            provider: plane.into(),
            requests: 0,
            billable_requests: 0,
            key_group_at_use: String::new(),
            pricing_version: String::new(),
            priced_from_ms,
            usage_units: units.iter().map(|(c, n)| ((*c).to_string(), *n)).collect(),
        }
    }

    pub(super) fn cost(per_request: i64, per_session: i64) -> Arc<CostBasis> {
        Arc::new(
            CostBasis::resolve_parts(None, 0, &BTreeMap::new()).with_plane_fees(
                &busbar_kernel::config::PlaneFeesMap::from([(
                    "sp".to_string(),
                    PlaneFees {
                        per_request,
                        per_session,
                    },
                )]),
            ),
        )
    }

    pub(super) fn class(count: i128, cost: i64) -> crate::v1::contract::ClassUsage {
        crate::v1::contract::ClassUsage {
            count: busbar_contract::Count::from_micros(count),
            cost,
        }
    }

    /// Plane `sp` prices `per_request` at 0 and `per_session` at 40; plane `zp` configures no fees.
    /// Each files the fee units its admission kept. The view shows `sp`'s one priced class alone
    /// (no `{per_request, cost 0}`) and no `zp` row at all: one member row, member "", spend 40.
    /// Red on dev (e0e15122d5): two member rows, and `sp`'s carries `per_request` at cost 0.
    #[test]
    fn a_fee_unit_its_era_prices_at_zero_is_omitted_from_the_usage_view() {
        let rows = vec![
            fee_row("sp", &[("per_request", ONE), ("per_session", ONE)], 0),
            fee_row("zp", &[("per_request", 2 * ONE), ("per_session", ONE)], 0),
        ];
        let view = super::operations::project_usage_rows_exact(
            cost(0, 40),
            None,
            None,
            UsageWindow {
                start: 0,
                end: 86_400,
            },
            0,
            (rows, HashMap::new(), Vec::new()),
        )
        .expect("the fee rows price");
        let want = BTreeMap::from([("per_session".to_string(), class(ONE, 40 * CENT_MICROS))]);
        let members: Vec<_> = view
            .by_member
            .iter()
            .map(|r| {
                (
                    r.member.as_str(),
                    r.upstream.as_str(),
                    r.usage.classes.clone(),
                )
            })
            .collect();
        assert_eq!(
            members,
            vec![("", "sp", want.clone())],
            "a zero-priced fee class is no fee: never a class of the view, and a fee row left \
             empty is no row"
        );
        assert_eq!(
            view.total.classes, want,
            "the total sums the priced fee alone"
        );
        assert_eq!(view.total.spend_micros, 40 * CENT_MICROS);
    }

    /// R12-ZEROFEE guard (reviewer 1 09:18): "priced at zero" is decided against the ROW's era,
    /// at read time, never at filing. Plane `sp` files a kept `per_request` its opening era (and
    /// the live rate card) prices at 0. An Amend then raises `per_request` to 3 over that past
    /// day: the filed unit is repriced and appears priced, beside the session fee (3 + 40 cents),
    /// priced by the amendment. Green on dev and with the read-side fix; red under a fix that
    /// drops the unit at filing or omits it by the live rate card.
    #[test]
    fn an_amend_that_prices_a_past_eras_zero_fee_reprices_the_filed_unit() {
        use busbar_kernel::cost::{Author, History, PriceEntryDraft, RateCard};
        const DAY: u64 = busbar_kernel::governance::METERING_BUCKET_SECS;
        let card = |per_request| {
            RateCard::absent(0).with_plane_fees([(
                "sp",
                PlaneFees {
                    per_request,
                    per_session: 40,
                },
            )])
        };
        let now = busbar_kernel::store::now();
        let day = busbar_kernel::governance::metering_bucket(now) - 2 * DAY;
        let mut history = History::opening(card(0), 0);
        history.append(PriceEntryDraft {
            effective_from: day * 1_000,
            effective_until: Some((day + DAY) * 1_000),
            rate_card: card(3),
            appended_at: busbar_kernel::store::now_ms(),
            author: Author::Amend {
                reason_hash: [9; 32],
            },
        });
        let amended = history.head_key().expect("the amendment has a key");
        let rows = vec![fee_row(
            "sp",
            &[("per_request", ONE), ("per_session", ONE)],
            0,
        )];
        let view = super::operations::project_usage_rows_exact(
            cost(0, 40),
            Some(Arc::new(history)),
            None,
            UsageWindow {
                start: day,
                end: day + DAY,
            },
            now,
            (rows, HashMap::new(), Vec::new()),
        )
        .expect("the fee row prices");
        let want = BTreeMap::from([
            ("per_request".to_string(), class(ONE, 3 * CENT_MICROS)),
            ("per_session".to_string(), class(ONE, 40 * CENT_MICROS)),
        ]);
        let members: Vec<_> = view
            .by_member
            .iter()
            .map(|r| {
                (
                    r.member.as_str(),
                    r.upstream.as_str(),
                    r.usage.classes.clone(),
                )
            })
            .collect();
        assert_eq!(
            members,
            vec![("", "sp", want.clone())],
            "the amended era prices the filed per_request: it is a fee again"
        );
        assert_eq!(view.total.spend_micros, 43 * CENT_MICROS);
        assert_eq!(view.rate_card_version, Some(amended.hex()));
    }
}

/// Every field of every tracing event the test's thread logged, as `name=value` text.
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<String>>);

struct CapturedFields<'a>(&'a mut String);

impl tracing::field::Visit for CapturedFields<'_> {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, " {}={:?}", field.name(), value);
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Captured {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        let mut line = String::new();
        event.record(&mut CapturedFields(&mut line));
        let mut all = self.0.lock().unwrap();
        all.push_str(&line);
        all.push('\n');
    }
}

/// BUSBAR-6005: the refusal of a reload-class read behind a held scan gate is also logged, with the
/// operation that was refused.
#[tokio::test(start_paused = true)]
async fn a_reload_class_read_behind_a_held_scan_gate_logs_busbar_6005() {
    use tracing_subscriber::layer::SubscriberExt as _;
    let captured = Captured::default();
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::registry().with(captured.clone()));
    let held = CATALOG_SCAN_GATE.lock().await;
    let plugins = busbar_kernel::config::PluginsCfg {
        enabled: true,
        dir: std::env::temp_dir()
            .join("busbar-6005-must-not-be-scanned")
            .to_string_lossy()
            .into_owned(),
        ..Default::default()
    };
    assert!(
        !captured.0.lock().unwrap().contains("diag=BUSBAR-6005"),
        "nothing logged before the refusal"
    );
    let refused = read_grammar(
        std::sync::Arc::new(busbar_kernel::appbuild::AcceptAll),
        plugins,
        Vec::new(),
        busbar_kernel::config::grammar::Fetch::None,
        "config.reload",
    )
    .await;
    assert!(matches!(refused, Err(AdminError::Unavailable(_))));
    let text = captured.0.lock().unwrap().clone();
    assert!(text.contains("diag=BUSBAR-6005"), "{text}");
    assert!(text.contains("config.reload"), "{text}");
    drop(held);
}

/// The refusal envelope of `response`: its status, the parsed body and the `X-Request-Id` header.
async fn refusal_of(
    response: axum::response::Response,
) -> (u16, busbar_contract::json::Value, String) {
    let status = response.status().as_u16();
    let request_id = response
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        busbar_contract::json::parse_value(&body).expect("the envelope is JSON"),
        request_id,
    )
}

/// ERR-ADMIN-unpriced: a group usage read over a class the rate card in force does not price
/// answers 409 `unpriced_class`, reason `unpriced`, not retryable, carrying its request id.
#[tokio::test]
async fn a_group_usage_read_over_an_unpriced_class_answers_409_unpriced() {
    let refusal = usage_refusal(
        "usage.group",
        &busbar_kernel::cost::MoneyError::ClassUnpriced {
            rate_card_seq: None,
            lane: "lane".to_string(),
            class: "web_search".to_string(),
        },
    );
    assert!(
        matches!(&refusal, AdminError::UnpricedClass { class: Some(c), .. } if c == "web_search"),
        "a class the card does not price is the unpriced-class refusal naming it: {refusal:?}"
    );
    let (status, body, request_id) = refusal_of(crate::v1::json::err_json(&refusal)).await;
    assert_eq!(status, 409);
    assert_eq!(body["code"], "BUSBAR-8111");
    assert_eq!(body["error"]["code"], "unpriced_class");
    assert_eq!(body["error"]["reason"], "unpriced");
    assert_eq!(body["error"]["retryable"], false);
    assert!(!request_id.is_empty());
    assert_eq!(body["error"]["request_id"], request_id.as_str());
}

/// ERR-ADMIN-settings_push: a hook settings edit that loses the race with another configuration
/// commit is a 409 `conflict` with reason `settings_push`, not retryable.
#[tokio::test]
async fn a_hook_settings_edit_racing_a_config_change_is_409_settings_push() {
    let raced =
        AdminError::Conflict("config changed during the settings change; retry".to_string())
            .declared(crate::v1::contract::taxonomy::Cond::SettingsPush);
    let (status, body, _) = refusal_of(crate::v1::json::err_json(&raced)).await;
    assert_eq!(status, 409);
    assert_eq!(body["error"]["code"], "conflict");
    assert_eq!(body["error"]["reason"], "settings_push");
    assert_eq!(body["error"]["retryable"], false);
}

/// BUSBAR-6005: a catalog read that cannot take the shared scan gate within its bound logs one
/// WARN diagnostic naming the operation, besides answering the retryable `Unavailable`.
#[tokio::test(start_paused = true)]
async fn the_plugin_catalog_scan_gate_timeout_diagnostic_is_logged_with_busbar_6005() {
    let (_guard, captured) = crate::test_support::capture_logs();
    let held = CATALOG_SCAN_GATE.lock().await;
    let plugins = busbar_kernel::config::PluginsCfg {
        enabled: true,
        dir: std::env::temp_dir()
            .join("busbar-f3src-6005-must-not-be-scanned")
            .to_string_lossy()
            .into_owned(),
        ..Default::default()
    };
    let refused = read_grammar(
        std::sync::Arc::new(busbar_kernel::appbuild::AcceptAll),
        plugins,
        Vec::new(),
        busbar_kernel::config::grammar::Fetch::None,
        "config.reload",
    )
    .await;
    assert!(matches!(refused, Err(AdminError::Unavailable(_))));
    drop(held);
    let logged = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
    assert_eq!(
        logged.matches("BUSBAR-6005").count(),
        1,
        "exactly one BUSBAR-6005 line: {logged}"
    );
    assert!(logged.contains("WARN"), "{logged}");
    assert!(logged.contains("config.reload"), "{logged}");
}

/// The catalog cache keeps an entry for 120 s: cached at `t`, it is served at `t + 119` and gone
/// at `t + 120`. (`catalog_cache_keeps_only_entries_within_its_ttl` states the same shape against
/// the symbolic constant, which holds at any value.)
#[test]
fn catalog_cache_ttl_secs_is_120_and_expires_at_it() {
    assert_eq!(CATALOG_CACHE_TTL_SECS, 120);
    let inserted_at = 1_000;
    for (now, served) in [(inserted_at + 119, true), (inserted_at + 120, false)] {
        let mut cache: HashMap<_, _> = HashMap::from([(
            std::path::PathBuf::from("plugins"),
            CatalogCacheEntry {
                key: 0,
                rows: Vec::new(),
                misses: 1,
                inserted_at,
            },
        )]);
        prune_catalog_cache(&mut cache, now);
        assert_eq!(
            cache.contains_key(std::path::Path::new("plugins")),
            served,
            "an entry cached at {inserted_at} read at {now}"
        );
    }
}

/// A caller waits 5 s for the plugin scan gate: at 4.999 s it is still waiting, at 5 s it has
/// been answered with the retryable `Unavailable`.
#[tokio::test(start_paused = true)]
async fn catalog_scan_gate_wait_fires_at_its_published_value() {
    assert_eq!(CATALOG_SCAN_GATE_WAIT, std::time::Duration::from_secs(5));
    let held = CATALOG_SCAN_GATE.lock().await;
    let waiter = tokio::spawn(scan_gate("test.gate-edge"));
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(std::time::Duration::from_millis(4_999)).await;
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    assert!(
        !waiter.is_finished(),
        "one millisecond before 5 s the wait has not fired"
    );
    tokio::time::advance(std::time::Duration::from_millis(1)).await;
    let answered = waiter.await.expect("the waiter task ends");
    assert!(
        matches!(answered, Err(AdminError::Unavailable(_))),
        "at 5 s the wait has fired"
    );
    drop(held);
}

/// A file changed less than 2 s before the reference clock is hashed by content, not trusted by
/// its stat. The ctime cannot be set from userspace, so the reference is placed relative to it:
/// 1 s after it is inside the window, 3 s after it is past it, and 2 s after it is past only when
/// the ctime has no sub-second part (the window is closed at its start: age >= 2 s).
#[cfg(unix)]
#[test]
fn fingerprint_racy_window_fires_at_its_published_value() {
    use std::os::unix::fs::MetadataExt as _;
    assert_eq!(FINGERPRINT_RACY_WINDOW, std::time::Duration::from_secs(2));
    let dir = tmp_plugins_dir("fingerprint-racy-edge");
    let archive = dir.join("plugin.tar.gz");
    std::fs::write(&archive, b"archive").unwrap();
    let meta = std::fs::metadata(&archive).unwrap();
    let changed = u64::try_from(meta.ctime()).unwrap();
    assert!(
        archive_stat_key(&meta, changed + 1).is_none(),
        "1 s old is inside the window"
    );
    assert_eq!(
        archive_stat_key(&meta, changed + 2).is_some(),
        meta.ctime_nsec() == 0,
        "2 s minus the sub-second part is inside the window; exactly 2 s is past it"
    );
    assert!(
        archive_stat_key(&meta, changed + 3).is_some(),
        "more than 2 s old is past the window"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

fn settings_with_keys(n: usize) -> busbar_contract::plugin_settings::Settings {
    let map: serde_json::Map<String, serde_json::Value> = (0..n)
        .map(|i| (format!("key{i:04}"), serde_json::Value::from(i)))
        .collect();
    busbar_contract::plugin_settings::Settings::from(map)
}

/// A hook's settings hold at most 256 keys: 256 are accepted, 257 are refused naming the cap.
#[test]
fn max_settings_keys_admits_256_and_refuses_257() {
    assert_eq!(MAX_SETTINGS_KEYS, 256);
    assert!(validate_hook_settings_size(&settings_with_keys(256)).is_ok());
    match validate_hook_settings_size(&settings_with_keys(257)) {
        Err(AdminError::Validation(why)) => {
            assert!(
                why.contains("too many keys (257, max 256)"),
                "the refusal names the count and the cap: {why}"
            );
        }
        other => panic!("257 settings keys are refused as a validation error: {other:?}"),
    }
}

/// A one-key settings object whose encoded form `{"k":"x..x"}` is exactly `encoded` bytes.
fn settings_encoded_as(encoded: usize) -> busbar_contract::plugin_settings::Settings {
    // `{"k":""}` is 8 bytes; every ASCII `x` adds one.
    let mut map = serde_json::Map::new();
    map.insert(
        "k".to_string(),
        serde_json::Value::from("x".repeat(encoded - 8)),
    );
    let settings = busbar_contract::plugin_settings::Settings::from(map);
    let bytes = settings.encode().expect("a string map encodes");
    let seal = busbar_kernel::seal::lend();
    assert_eq!(
        bytes.expose(&seal).len(),
        encoded,
        "the fixture encodes to the size under test"
    );
    settings
}

/// A hook's settings encode to at most 64 KiB: exactly 65_536 encoded bytes are accepted, 65_537
/// are refused naming the size and the cap.
#[test]
fn max_settings_bytes_admits_64_kib_and_refuses_one_more_byte() {
    assert_eq!(MAX_SETTINGS_BYTES, 65_536);
    assert!(
        validate_hook_settings_size(&settings_encoded_as(MAX_SETTINGS_BYTES)).is_ok(),
        "settings encoding to exactly MAX_SETTINGS_BYTES are accepted"
    );
    match validate_hook_settings_size(&settings_encoded_as(MAX_SETTINGS_BYTES + 1)) {
        Err(AdminError::Validation(why)) => {
            assert!(
                why.contains("settings too large (65537 bytes, max 65536)"),
                "the refusal names the size and the cap: {why}"
            );
        }
        other => {
            panic!("65_537 encoded settings bytes are refused as a validation error: {other:?}")
        }
    }
}

/// A manifest `settings_schema` may nest 64 levels deep: 64 are accepted, 65 are refused naming
/// the cap.
#[test]
fn max_inspect_schema_json_depth_admits_64_and_refuses_65() {
    assert_eq!(MAX_INSPECT_SCHEMA_JSON_DEPTH, 64);
    let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
    assert!(schema_json_within_bounds(&nested(64)).is_ok());
    let refused = schema_json_within_bounds(&nested(65)).unwrap_err();
    assert!(
        refused.contains("deeper than the 64-level cap"),
        "the refusal names the cap: {refused}"
    );
}

/// `depth` nested JSON arrays: `[[...]]`.
fn nested_arrays(depth: u32) -> String {
    let depth = usize::try_from(depth).expect("fits");
    format!("{}{}", "[".repeat(depth), "]".repeat(depth))
}

/// LIM-MAX_INSPECT_SCHEMA_JSON_DEPTH: a settings_schema nested exactly
/// MAX_INSPECT_SCHEMA_JSON_DEPTH levels is within the bound.
#[test]
fn lim_max_inspect_schema_json_depth_at_limit_accepted() {
    let text = nested_arrays(MAX_INSPECT_SCHEMA_JSON_DEPTH);
    let result = schema_json_within_bounds(&text);
    assert!(
        result.is_ok(),
        "a schema nested exactly the bound is accepted: {result:?}"
    );
}

/// LIM-MAX_INSPECT_SCHEMA_JSON_DEPTH: a settings_schema nested one level deeper than
/// MAX_INSPECT_SCHEMA_JSON_DEPTH is refused.
#[test]
fn lim_max_inspect_schema_json_depth_over_limit_refused() {
    let text = nested_arrays(MAX_INSPECT_SCHEMA_JSON_DEPTH + 1);
    match schema_json_within_bounds(&text) {
        Err(message) => assert!(
            message.contains("nests deeper than"),
            "the refusal is the depth bound: {message}"
        ),
        Ok(()) => panic!("a schema nested one level past the bound is refused"),
    }
}

/// FIPS full-plugin contract (`GET /info` + `GET /plugins`): when the plugin registry surfaces
/// `fips_verified`, `known_non_fips`, and `unverified` plugins, `/info.warnings` emits
/// `non_fips_plugin_loaded` only for the non-compliant plugins and `/plugins` renders each row's
/// `fips` compliance tier object.
#[tokio::test]
async fn info_and_plugins_surface_non_fips_plugin_callouts_and_tiers() {
    use busbar_contract::plugin_rows::FipsClassification;
    use busbar_contract::plugin_rows::FipsStatus;
    use busbar_contract::plugin_rows::{PluginRows, Provenance, Row, Skipped, Trust};
    use busbar_kernel::admission::{Admitted, PluginAdmission, Refusal};

    #[derive(Debug)]
    struct StubFipsRegistry;

    impl StubFipsRegistry {
        fn rows() -> Vec<Row> {
            [
                (
                    "busbar-store-fipsver.tar.gz",
                    "fipsver",
                    "busbar-store-fipsver",
                    Trust::Trusted {
                        publisher: "busbar".into(),
                        first_party: true,
                    },
                ),
                (
                    "busbar-store-oracle.tar.gz",
                    "oracle",
                    "busbar-store-oracle",
                    Trust::Trusted {
                        publisher: "busbar".into(),
                        first_party: true,
                    },
                ),
                (
                    "acme-store-thirdparty.tar.gz",
                    "thirdparty",
                    "acme-store-thirdparty",
                    Trust::Allowed {
                        reason: "allow_untrusted".into(),
                        setting: "allow_untrusted",
                    },
                ),
            ]
            .into_iter()
            .map(|(file, alias, name, trust)| Row {
                file: file.into(),
                key: alias.into(),
                name: name.into(),
                alias: alias.into(),
                kind: "store".into(),
                version: "1.6.0".into(),
                abi_version: 3,
                trust,
                ephemeral: false,
                provenance: Provenance::Directory,
                needs_prompt: Default::default(),
                needs_user: Default::default(),
                settings_schema: None,
            })
            .collect()
        }
    }

    impl PluginRows for StubFipsRegistry {
        fn resolve(&self, name_or_alias: &str) -> Option<Row> {
            Self::rows()
                .into_iter()
                .find(|r| r.name == name_or_alias || r.alias == name_or_alias)
        }

        fn fips_status(&self, name_or_alias: &str) -> Option<FipsClassification> {
            match name_or_alias {
                "busbar-store-fipsver" | "fipsver" => Some(FipsClassification {
                    status: FipsStatus::FipsVerified,
                    reason: None,
                }),
                "busbar-store-oracle" | "oracle" => Some(FipsClassification {
                    status: FipsStatus::KnownNonFips,
                    reason: Some("Oracle store uses non-FIPS authentication".into()),
                }),
                "acme-store-thirdparty" | "thirdparty" => Some(FipsClassification {
                    status: FipsStatus::Unverified,
                    reason: Some("third-party plugin cannot be verified as FIPS-compliant".into()),
                }),
                _ => None,
            }
        }

        fn unresolved_reason(&self, _name_or_alias: &str) -> Option<Skipped> {
            None
        }

        fn loadable(&self) -> Vec<Row> {
            Self::rows()
        }

        fn linked(&self) -> Vec<Row> {
            Vec::new()
        }

        fn skipped(&self) -> Vec<Skipped> {
            Vec::new()
        }

        fn secret_refusal(&self, name_or_alias: &str) -> String {
            name_or_alias.to_owned()
        }

        fn kind_refusal(&self, _kind: &str, _purpose: &str, name_or_alias: &str) -> String {
            name_or_alias.to_owned()
        }

        fn secret_slots(&self, _name_or_alias: &str) -> Vec<String> {
            Vec::new()
        }

        fn as_any(&self) -> &dyn std::any::Any {
            self
        }

        fn into_any(self: Arc<Self>) -> Arc<dyn std::any::Any + Send + Sync> {
            self
        }
    }

    struct StubFipsAdmission;

    impl PluginAdmission for StubFipsAdmission {
        fn is_tarball(&self, file: &str) -> bool {
            file.ends_with(".tar.gz")
        }

        fn max_tarball_bytes(&self) -> u64 {
            64 * 1024
        }

        fn restart_default(&self, _kind: &str) -> bool {
            true
        }

        fn policy_resolves(&self, _cfg: &busbar_kernel::config::PluginsCfg) -> Result<(), String> {
            Ok(())
        }

        fn inventory(
            &self,
            _dir: &std::path::Path,
            _cfg: &busbar_kernel::config::PluginsCfg,
        ) -> Result<Vec<Inventoried>, String> {
            Ok(StubFipsRegistry::rows()
                .into_iter()
                .map(|r| Inventoried {
                    file: r.file,
                    stated: Some(Stated {
                        name: r.name,
                        alias: r.alias,
                        kind: r.kind,
                        version: r.version,
                        signature_present: matches!(r.trust, Trust::Trusted { .. }),
                        publisher: match &r.trust {
                            Trust::Trusted { publisher, .. } => publisher.clone(),
                            Trust::Allowed { .. } => "acme".into(),
                        },
                        abi_version: r.abi_version,
                        settings_schema: None,
                        configuration: None,
                    }),
                    signature: match r.trust {
                        Trust::Trusted { .. } => "first-party".into(),
                        Trust::Allowed { .. } => "unsigned (allowed)".into(),
                    },
                    status: "ready".into(),
                })
                .collect())
        }

        fn admit_upload(
            &self,
            _dir: &std::path::Path,
            _file: &str,
            _tarball: &[u8],
            _cfg: &busbar_kernel::config::PluginsCfg,
        ) -> Result<Admitted, Refusal> {
            Err(Refusal::Validation("unused".into()))
        }

        fn inspect(
            &self,
            _tarball: &[u8],
            _cfg: &busbar_kernel::config::PluginsCfg,
        ) -> Result<(Stated, Judged), Refusal> {
            Err(Refusal::Validation("unused".into()))
        }

        fn rollback_target(
            &self,
            _file: &str,
            _bytes: &[u8],
            _cfg: &busbar_kernel::config::PluginsCfg,
        ) -> Result<Stated, Refusal> {
            Err(Refusal::Validation("unused".into()))
        }
    }

    let dir = tmp_plugins_dir("fips-admin-view");
    let registry: Arc<dyn PluginRows> = Arc::new(StubFipsRegistry);
    let resolver = Arc::new(busbar_kernel::config::secret::SecretResolver::builtins_only());
    let auth_cfg = busbar_kernel::config::AuthCfg::default_none();
    let auth = Arc::new(
        busbar_kernel::auth::AuthMiddleware::new(&auth_cfg, &registry, &resolver).unwrap(),
    );
    let admin_modules = Arc::new(
        busbar_kernel::auth::AdminAuthChain::build(&auth_cfg, &registry, &resolver).unwrap(),
    );
    let app = Arc::new(busbar_kernel::state::App::from_test_parts(
        busbar_kernel::state::AppParts {
            fallback_runtime_key: "",
            port_seats: Default::default(),
            exports: Default::default(),
            root_rules: Arc::new(busbar_kernel::appbuild::AcceptAll),
            config_projection: Default::default(),
            config_tables: Default::default(),
            store: Arc::new(busbar_kernel::store::HealthState::new(Vec::new())),
            limits: Default::default(),
            session_store: Arc::new(busbar_kernel::session::SessionStore::new(1024, None)),
            incremental_scan: false,
            auth,
            plugin_registry: registry,
            hook_registry: Default::default(),
            global_hooks: Default::default(),
            base_hook_names: Default::default(),
            groups_registry: Default::default(),
            base_group_names: Default::default(),
            identity_providers: Default::default(),
            export_defs: Default::default(),
            admin: Default::default(),
            admin_chain: Default::default(),
            admin_modules,
            public_url: None,
            issuer: None,
            demotion_record: Default::default(),
            amendments: Default::default(),
            planes: Default::default(),
            plane_slots: Default::default(),
            plane_sections: None,
            auth_scope_caps: Default::default(),
            role_bindings: Default::default(),
            config_path: None,
            providers_path: None,
            overlay_path: None,
            config_version: 0,
            max_keys_per_principal: 0,
            max_auto_provisioned_groups: 0,
            governance: None,
            secret_resolver: resolver,
            cost: Arc::new(busbar_kernel::cost::CostBasis::flat(1)),
            plugins_dir: dir.clone(),
            plugins_cfg: Default::default(),
            plugin_admission: Some(&StubFipsAdmission),
            self_key_ttl_secs: busbar_kernel::governance::mint_policy::DEFAULT_KEY_TTL_SECS,
            mint_policy: Default::default(),
            request_id_counter: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            plugin_routes: Arc::new(busbar_kernel::plugin_routes::PluginRouteTable::empty()),
            boot_route_paths: Default::default(),
            planes_awaiting_restart: Default::default(),
        },
    ));

    let service = AdminService::new(app);
    let info = service.info(&[]).await.expect("info answers");
    let fips_warnings: Vec<_> = info
        .warnings
        .iter()
        .filter(|w| w.code == "non_fips_plugin_loaded")
        .collect();
    assert_eq!(
        fips_warnings.len(),
        2,
        "2 non-compliant plugins surfaced on /info: {fips_warnings:?}"
    );
    assert!(
        fips_warnings
            .iter()
            .any(|w| w.message.contains("busbar-store-oracle")
                && w.message.contains("known_non_fips")),
        "missing known_non_fips warning: {fips_warnings:?}"
    );
    assert!(
        fips_warnings.iter().any(
            |w| w.message.contains("acme-store-thirdparty") && w.message.contains("unverified")
        ),
        "missing unverified warning: {fips_warnings:?}"
    );
    assert!(
        !fips_warnings
            .iter()
            .any(|w| w.message.contains("busbar-store-fipsver")),
        "fips_verified plugin must not emit a warning: {fips_warnings:?}"
    );

    let catalog = service
        .list_plugins_current("store")
        .expect("plugins catalog answers");
    let serialized = serde_json::to_value(&catalog.items).expect("serialize plugin rows");
    let items = serialized.as_array().expect("items array");
    let find_item = |name: &str| {
        items
            .iter()
            .find(|r| r["name"].as_str() == Some(name))
            .unwrap_or_else(|| panic!("{name} missing in {serialized}"))
    };

    let fv = find_item("busbar-store-fipsver");
    assert_eq!(fv["fips"]["status"].as_str(), Some("fips_verified"), "{fv}");
    assert_eq!(fv["fips"]["compliant"].as_bool(), Some(true), "{fv}");
    assert!(fv["fips"]["notice"].is_null(), "{fv}");

    let or = find_item("busbar-store-oracle");
    assert_eq!(
        or["fips"]["status"].as_str(),
        Some("known_non_fips"),
        "{or}"
    );
    assert_eq!(or["fips"]["compliant"].as_bool(), Some(false), "{or}");
    assert_eq!(
        or["fips"]["notice"].as_str(),
        Some("Oracle store uses non-FIPS authentication"),
        "{or}"
    );

    let tp = find_item("acme-store-thirdparty");
    assert_eq!(tp["fips"]["status"].as_str(), Some("unverified"), "{tp}");
    assert_eq!(tp["fips"]["compliant"].as_bool(), Some(false), "{tp}");
    assert_eq!(
        tp["fips"]["notice"].as_str(),
        Some("third-party plugin cannot be verified as FIPS-compliant"),
        "{tp}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// configuration.md `pricing`: a plugin's ledger thing is priced on its subject `<kind>/<instance>`, and a thing no
/// entry prices is recorded, never billed. Its metering row in `GET /usage` is a `by_member` row named by that
/// subject (never the encoded lane, never a plane member: no plane facts), its counts are kept, and an unpriced
/// thing reads at nothing (the read does not refuse).
#[test]
fn a_plugin_ledger_metering_row_is_filed_under_its_subject_and_an_unpriced_thing_reads_at_nothing()
{
    use busbar_contract::count::Count;
    use busbar_contract::records::MeteringRow;
    use busbar_kernel::cost::CostBasis;
    use std::collections::BTreeMap;
    let cost = CostBasis::resolve_parts(
        Some(&BTreeMap::from([(
            "priced-model".into(),
            busbar_kernel::config::RateEntryCfg::of([
                (busbar_contract::test_units::UNIT_INPUT, 16000),
                (busbar_contract::test_units::UNIT_OUTPUT, 0),
                (busbar_contract::test_units::UNIT_CACHE_READ, 0),
                (busbar_contract::test_units::UNIT_CACHE_WRITE, 16000),
            ]),
        )])),
        0,
        &BTreeMap::new(),
    );
    let row = MeteringRow {
        pricing: None,
        scale: 6,
        key_id: "ledger-key".into(),
        lane: busbar_kernel::cost::measurement_lane("auth", "corp-ldap"),
        provider: String::new(),
        requests: 0,
        billable_requests: 0,
        key_group_at_use: String::new(),
        pricing_version: String::new(),
        priced_from_ms: 0,
        usage_units: BTreeMap::from([("connections".to_string(), 3_000_000)]),
    };
    let view = super::operations::project_usage_rows(
        Arc::new(cost),
        None,
        None,
        UsageWindow {
            start: 0,
            end: 86_400,
        },
        0,
        (vec![row], HashMap::new(), Vec::new()),
    );
    let Ok(view) = view else {
        panic!("an unpriced plugin thing never refuses the usage read");
    };
    assert_eq!(view.by_member.len(), 1);
    let member = &view.by_member[0];
    assert_eq!(member.member, "auth/corp-ldap", "filed under its subject");
    assert!(
        member.attributes.is_empty(),
        "no plane facts: it is no plane member"
    );
    assert_eq!(
        member.usage.classes["connections"].count,
        Count::from(3u64),
        "its counts are kept"
    );
    assert_eq!(
        member.usage.spend_micros, 0,
        "an unpriced thing bills nothing"
    );
    assert_eq!(view.total.spend_micros, 0);
}
