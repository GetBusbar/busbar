// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-ON-BOOT r41 §9 C1 reds (a) goldens, (j), (l), (t) and (x)(1)-(3), through `plan` and
//! `write` on a scratch config directory.

use std::cell::RefCell;

use crate::scratch::{accept, facts, Scratch, CARRIED_LISTEN, OPEN_CHAIN_1_5_5};
use crate::{plan, write, Facts, Inputs, Refusal, Written, UPGRADE_FIRST};

/// Plan and write `config` (beside an empty providers.yaml) with `facts`; the written config.yaml
/// and the plan's report.
fn upgrade(config: &str, facts: &Facts) -> (String, Vec<String>) {
    let scratch = Scratch::new();
    let path = scratch.deployment(config);
    let planned = plan(&Inputs::new(&path, facts, &accept))
        .unwrap_or_else(|refusal| panic!("planned: {refusal}"));
    let report = planned.report().to_vec();
    assert_eq!(write(&planned, &accept), Ok(Written::Stamped));
    assert_eq!(
        crate::scratch::recovered(crate::backup_path(&path)),
        config,
        "config.yaml.1.5.5 is byte-identical"
    );
    (std::fs::read_to_string(&path).unwrap(), report)
}

/// (a) goldens and (j): each 1.5.5 fixture is rewritten once to its golden, byte for byte through
/// the patch writer. The store-less default install gains `store: {module: memory}`, the block
/// 1.5.5 implied (AGREED QM2); the fleet config loses its overlay selector and its hostless
/// metadata entry (its zero cache-write rate is kept as written: no plane converts it here, RULING
/// (c)), gains the open unit at 0 and the ungoverned binding, and
/// keeps every comment, quote and blank line, its store module word as written. Both served
/// `listen: 0.0.0.0:8080` without TLS, so both gain its carried plaintext acceptance (UD-22).
#[test]
fn the_1_5_5_goldens_are_rewritten_byte_for_byte() {
    let fleet = Facts {
        open_units: vec!["web_search".to_owned()],
        ..facts()
    };
    for (name, source, golden, facts) in [
        (
            "store_less",
            include_str!("golden/store_less.1.5.5.yaml"),
            include_str!("golden/store_less.1.6.yaml"),
            facts(),
        ),
        (
            "fleet",
            include_str!("golden/fleet.1.5.5.yaml"),
            include_str!("golden/fleet.1.6.yaml"),
            fleet,
        ),
    ] {
        let (written, report) = upgrade(source, &facts);
        assert_eq!(written, golden, "{name}: the rewritten config.yaml");
        assert!(!report.is_empty(), "{name}: every change is reported");
    }
}

/// (j): the store-less shapes 1.5.5 ran on its built-in store each get the explicit block, one
/// report line, and nothing else changes: no block, a null block, and a block naming no module
/// (its keys kept; the store's own migrate drops what it does not read). None has an `auth:` block,
/// so each also gains the open chain at its schema position, before `store` (MIG-155-SHAPES).
#[test]
fn a_store_less_1_5_5_config_names_the_store_1_5_5_implied() {
    for (source, store) in [
        ("listen: x\n", "store:\n  module: memory\n"),
        ("listen: x\nstore:\n", "store:\n  module: memory\n"),
        (
            "listen: x\nstore: {token: x}\n",
            "store: {module: memory, token: x}\n",
        ),
        (
            "listen: x\nstore: {module: ~, token: x}\n",
            "store: {module: memory, token: x}\n",
        ),
    ] {
        let (written, report) = upgrade(source, &facts());
        let golden = format!("config_version: 1\nlisten: x\n{OPEN_CHAIN_1_5_5}{store}");
        assert_eq!(written, golden, "{source:?}");
        assert_eq!(
            report
                .iter()
                .filter(|line| line.starts_with("store"))
                .count(),
            1,
            "{report:?}"
        );
    }
    // A config that names its store keeps it, whatever the word.
    let (written, report) = upgrade(
        "auth: {chain: [keys]}\nstore:\n  module: postgres\n",
        &facts(),
    );
    // No `listen`: 1.5.5 served its default 0.0.0.0:8080 without TLS, so the listener's acceptance is
    // carried (UD-22); the store block is kept.
    assert_eq!(
        written,
        format!("config_version: 1\n{CARRIED_LISTEN}auth: {{chain: [keys]}}\nstore:\n  module: postgres\n")
    );
    // 1b always reports the overlay it looked for (package 2) and, from 1.5.5, where the log filter
    // now lives (UD-45); the chain changed nothing of the store.
    assert!(
        report.iter().all(|line| line.starts_with("overlay: ")
            || line == crate::LOG_SURFACE_LINE
            || crate::carried_listener_audit(line).is_some()),
        "{report:?}"
    );
}

/// MIG-155-SHAPES (owner, 20 Nov: old settings are migrated, never refused; supersedes #358's
/// "refuse, no auto-write", which left a 1.5.5 config with no `auth:` block unbootable): 1.5.5 ran a
/// config with no `auth:` block, or a null one, as an open relay. The upgrade writes the explicit
/// spelling of what 1.5.5 served, `auth: {chain: [anonymous]}` with the binding that keeps its reach
/// (`role_bindings.anonymous."*": {allowed_pools: ["*"]}`), and reports one BUSBAR-8014 line. A
/// config whose own chain names a member gets no item and no change.
#[test]
fn a_1_5_5_config_with_no_auth_block_gets_the_explicit_open_chain_and_its_reach() {
    use busbar_contract::yaml::{self, Value, ValueExt};
    let code = busbar_kernel::diagnostics::OPEN_RELAY_NO_AUTH
        .banner()
        .to_string();
    let words = |value: &Value| {
        value.as_sequence().map(|items| {
            items
                .iter()
                .filter_map(ValueExt::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
    };
    for source in [
        "listen: x\nstore: {module: sqlite}\n",
        "listen: x\nauth:\nstore: {module: sqlite}\n",
    ] {
        let (written, report) = upgrade(source, &facts());
        let tree: Value = yaml::from_str(&written).unwrap();
        let auth = tree.at("auth");
        assert_eq!(
            words(auth.at("chain")),
            Some(vec!["anonymous".to_owned()]),
            "the open chain is written: {written}"
        );
        assert_eq!(
            words(
                auth.at("role_bindings")
                    .at("anonymous")
                    .at("*")
                    .at("allowed_pools")
            ),
            Some(vec!["*".to_owned()]),
            "the 1.5.5 reach (every pool) is written: {written}"
        );
        let items: Vec<&String> = report.iter().filter(|line| line.contains(&code)).collect();
        assert_eq!(items.len(), 1, "{report:?}");
        assert!(
            items[0].contains("no `auth:` block")
                && items[0].contains("wrote")
                && items[0].contains("chain: [keys]"),
            "the item says what was written and how to close it: {}",
            items[0]
        );
    }
    for source in [
        "listen: x\nauth:\n  chain: [keys]\nstore: {module: sqlite}\n",
        "listen: x\nauth: {chain: [keys]}\nstore: {module: sqlite}\n",
    ] {
        let (written, report) = upgrade(source, &facts());
        assert_eq!(
            written,
            format!("config_version: 1\n{source}"),
            "{source:?}"
        );
        assert!(
            !report.iter().any(|line| line.contains(&code)),
            "{report:?}"
        );
    }
}

/// Designer 2A, YAML-3.0-MOVE r3 ruling (MATCH, 24 Nov): 1.5.5 read its data chain with
/// `#[serde(default)]` and ran an EMPTY one as the open front door, however the document spelled it
/// (1.5.5 `config/mod.rs:680-683`, `main.rs:3057-3066`). Every spelling upgrades to the ONE form a
/// config with no `auth:` block gets: `chain: [anonymous]`, the binding that keeps the 1.5.5 reach,
/// and one BUSBAR-8014 line naming the spelling found; the rest of the block is kept as written.
#[test]
fn every_1_5_5_spelling_of_the_empty_chain_upgrades_to_the_open_chain_and_its_reach() {
    use busbar_contract::yaml::{self, Value, ValueExt};
    let code = busbar_kernel::diagnostics::OPEN_RELAY_NO_AUTH
        .banner()
        .to_string();
    let words = |value: &Value| {
        value.as_sequence().map(|items| {
            items
                .iter()
                .filter_map(ValueExt::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
    };
    for (auth, spelling) in [
        ("auth:\n  chain: []\n", "`auth.chain: []`"),
        ("auth: {chain: []}\n", "`auth.chain: []`"),
        ("auth:\n  chain:\n", "`auth.chain:` written with no value"),
        ("auth: {}\n", "an `auth:` block with no `chain:`"),
        (
            "auth:\n  admin_auth: [corp]\n",
            "an `auth:` block with no `chain:`",
        ),
    ] {
        let source = format!("listen: x\n{auth}store: {{module: sqlite}}\n");
        let (written, report) = upgrade(&source, &facts());
        let tree: Value = yaml::from_str(&written).unwrap();
        let block = tree.at("auth");
        assert_eq!(
            words(block.at("chain")),
            Some(vec!["anonymous".to_owned()]),
            "the open chain is written for {auth:?}: {written}"
        );
        assert_eq!(
            words(
                block
                    .at("role_bindings")
                    .at("anonymous")
                    .at("*")
                    .at("allowed_pools")
            ),
            Some(vec!["*".to_owned()]),
            "the 1.5.5 reach (every pool) is written for {auth:?}: {written}"
        );
        if auth.contains("admin_auth") {
            assert_eq!(
                words(block.at("admin_auth")),
                Some(vec!["corp".to_owned()]),
                "the admin chain is kept as written: {written}"
            );
        }
        let items: Vec<&String> = report.iter().filter(|line| line.contains(&code)).collect();
        assert_eq!(
            items.len(),
            1,
            "one BUSBAR-8014 line for {auth:?}: {report:?}"
        );
        assert!(
            items[0].contains(spelling)
                && items[0].contains("open relay")
                && items[0].contains("chain: [keys]"),
            "the item names the spelling found ({spelling}), what was written and how to close \
             it: {}",
            items[0]
        );
    }
}

/// (j) and (l): `module:` values are the plugins' (step 2): the migrator resolves no name. A 1.5.5
/// name a P0 plugin declares as a former name, and 1.5.5's retired `redis`, reach the boot's parse
/// as written; 1.5.5's name-based marker is not copied, so `redis` is not refused here (the loader's
/// unknown-module refusal carries `UPGRADE_FIRST` on this boot, `upgrade::unknown_module`).
#[test]
fn module_words_are_left_as_written() {
    for module in [
        "busbar-store-sqlite-plugin",
        "busbar-store-valkey-plugin",
        "redis",
    ] {
        let source = format!(
            "store: {{module: {module}}}\nsecrets:\n  vault: {{module: busbar-hashicorp-vault, settings: {{address: x}}}}\n"
        );
        let seen = RefCell::new(None);
        let check = |text: &str, _: Option<&str>| -> Result<(), String> {
            *seen.borrow_mut() = Some(text.to_owned());
            Ok(())
        };
        let scratch = Scratch::new();
        let path = scratch.deployment(&source);
        let planned = plan(&Inputs::new(&path, &facts(), &check))
            .unwrap_or_else(|refusal| panic!("{module}: {refusal}"));
        assert_eq!(
            planned.planned(),
            format!("config_version: 1\n{CARRIED_LISTEN}{OPEN_CHAIN_1_5_5}{source}")
        );
        assert_eq!(seen.borrow().as_deref(), Some(planned.planned()));
    }
}

/// (t): what the deleted passes' inputs now get. A 1.4.x shape that no v1.5.5 marker names reaches
/// the boot's strict parse unchanged and is refused CONFIG with the parse's own text and
/// `UPGRADE_FIRST`, word for word; a marker shape is refused UNSUPPORTED by 1a. Nothing is written.
#[test]
fn the_deleted_passes_inputs_reach_the_strict_parse_unchanged() {
    for shape in [
        "budget_period: month\n",
        "pools:\n  fast:\n    policy: weighted\n",
        "tool_pools: {}\n",
        "pools:\n  fast:\n    deadline_secs: 5\n",
        "pools:\n  fast:\n    hooks:\n      - audit: {at: route}\n",
    ] {
        let source = format!("{shape}store: {{module: sqlite}}\n");
        let seen = RefCell::new(None);
        let check = |text: &str, _: Option<&str>| -> Result<(), String> {
            *seen.borrow_mut() = Some(text.to_owned());
            Err("config.yaml: unknown field".to_owned())
        };
        let scratch = Scratch::new();
        let path = scratch.deployment(&source);
        let refused = plan(&Inputs::new(&path, &facts(), &check)).unwrap_err();
        assert_eq!(
            seen.borrow().as_deref(),
            Some(format!("config_version: 1\n{CARRIED_LISTEN}{OPEN_CHAIN_1_5_5}{source}").as_str()),
            "{shape:?} reaches the parse unchanged (beside the carried listener acceptance, UD-22, \
             and the open chain, MIG-155-SHAPES)"
        );
        assert_eq!(
            refused.to_string(),
            format!("CONFIG: config.yaml: unknown field\n{UPGRADE_FIRST}")
        );
        assert_eq!(scratch.names(), ["config.yaml", "providers.yaml"]);
    }
    for (shape, marker) in [
        (
            "pools:\n  fast:\n    on_exhausted: {action: reject}\n",
            "`pools.fast.on_exhausted.action:` (the action wrapper is gone; use a bare \
             `reject`/`least_bad` or `{ fallback_pool: <pool> }`)",
        ),
        (
            "governance: {}\n",
            "`governance:` block (dissolved into store / rate_card / per_request_fee / groups / \
             advanced / auth)",
        ),
    ] {
        let scratch = Scratch::new();
        let path = scratch.deployment(&format!("{shape}store: {{module: sqlite}}\n"));
        let never = |_: &str, _: Option<&str>| -> Result<(), String> {
            panic!("1a refuses before the parse")
        };
        let refused = plan(&Inputs::new(&path, &facts(), &never)).unwrap_err();
        assert_eq!(refused.word(), "UNSUPPORTED", "{refused}");
        assert!(
            refused.to_string().contains(&format!("\n  - {marker}\n")),
            "{refused}"
        );
        assert!(refused.to_string().ends_with(UPGRADE_FIRST), "{refused}");
        assert_eq!(scratch.names(), ["config.yaml", "providers.yaml"]);
    }
}

/// (x)(1)-(3): the open units come from the boot's facts (the installed planes), never a list the
/// migrator reads. (1) A lane that prices none of them gains each at 0 with one report line. (2) An
/// extra billable class in the facts is priced too. (3) Facts missing a unit the boot's own parse
/// requires: the parse refuses CONFIG at the end of the plan, naming the lane and unit, and nothing
/// is written.
#[test]
fn the_open_units_are_the_boots_facts_and_the_boots_parse_judges_them() {
    let source =
        "rate_card:\n  claude: {input_utok: 3, output_utok: 15}\nstore: {module: sqlite}\n";
    let with = |units: &[&str]| Facts {
        open_units: units.iter().map(|unit| (*unit).to_owned()).collect(),
        ..facts()
    };
    let (written, report) = upgrade(source, &with(&["web_search"]));
    assert_eq!(
        written,
        format!(
            "config_version: 1\n{CARRIED_LISTEN}{OPEN_CHAIN_1_5_5}rate_card:\n  claude: {{input_utok: 3, output_utok: \
             15, units: {{web_search: 0}}}}\nstore: {{module: sqlite}}\n"
        )
    );
    assert_eq!(
        report
            .iter()
            .filter(|line| line.starts_with("rate_card.claude.units: added web_search at 0"))
            .count(),
        1,
        "{report:?}"
    );
    let (written, _) = upgrade(source, &with(&["web_search", "image_tile"]));
    assert!(
        written.contains("units: {web_search: 0, image_tile: 0}"),
        "{written}"
    );
    let requires = |text: &str, _: Option<&str>| -> Result<(), String> {
        if text.contains("web_search: 0") {
            Ok(())
        } else {
            Err("config.yaml: rate_card.claude: billable unit `web_search` is not priced".into())
        }
    };
    let scratch = Scratch::new();
    let path = scratch.deployment(source);
    let refused = plan(&Inputs::new(&path, &with(&[]), &requires)).unwrap_err();
    assert!(
        matches!(&refused, Refusal::Config(text) if text.contains("rate_card.claude") && text.contains("web_search")),
        "{refused}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    assert_eq!(scratch.names(), ["config.yaml", "providers.yaml"]);
}

/// C-TRANSPORT policy §8 test 13 (`upgrade_from_155_shape_carries_acceptance`, WBS rule 10): a
/// 1.5.5-shaped config with the printed `insecure_transport` line added under an instance block
/// plans, stamps and keeps the key byte for byte, in the base config (1d, the patch writer), in an
/// overlay-held hook (1c's `HookCfg` conversion sets the key aside and puts it back) and in an
/// overlay named-map instance.
#[test]
fn upgrade_from_155_shape_carries_acceptance() {
    const LINE: &str =
        "{ accept: plaintext, reason: \"pg sidecar on the pod network; INFRA-142\" }";
    let base = format!(
        "listen: 0.0.0.0:8080\nstore:\n  module: pg\n  settings: {{url: 'postgres://db/x?sslmode=disable'}}\n  insecure_transport: {LINE}\nidentity-providers:\n  corp-ldap:\n    module: ldap\n    settings: {{url: 'ldap://dc1.corp'}}\n    insecure_transport: {LINE}\n"
    );
    let (written, _) = upgrade(&base, &facts());
    assert_eq!(
        written
            .matches(&format!("insecure_transport: {LINE}"))
            .count(),
        2,
        "both blocks keep the line byte for byte:\n{written}"
    );
    assert!(written.starts_with("config_version: 1\n"));

    let scratch = Scratch::new();
    let path = scratch.deployment(
        "listen: 0.0.0.0:8080\nstore: {module: pg, settings: {url: x}}\nmodels:\n  m: {provider: p}\n",
    );
    scratch.file(
        crate::overlay::DEFAULT_OVERLAY_FILENAME,
        r#"{"version": 1,
  "hooks": {"wr": {"kind": "gate", "module": "webrequest", "insecure_transport": {"accept": "plaintext", "reason": "loopback collector"}}},
  "named_maps": {"export": {"otlp1": {"module": "otlp", "settings": {"url": "http://127.0.0.1:4318"}, "insecure_transport": {"accept": "plaintext", "reason": "loopback collector"}}}}}"#,
    );
    let planned = plan(&Inputs::new(&path, &facts(), &accept))
        .unwrap_or_else(|refusal| panic!("planned: {refusal}"));
    let tree = crate::patch::document(planned.planned()).expect("a mapping");
    let hook = busbar_contract::yaml::ValueExt::get(&tree, "hooks")
        .and_then(|hooks| busbar_contract::yaml::ValueExt::get(hooks, "wr"))
        .expect("the overlay hook is folded");
    let reason = |value: Option<&busbar_contract::yaml::Value>| {
        value
            .and_then(|value| busbar_contract::yaml::ValueExt::get(value, "insecure_transport"))
            .and_then(|value| busbar_contract::yaml::ValueExt::get(value, "reason"))
            .and_then(busbar_contract::yaml::ValueExt::as_str)
            .map(str::to_owned)
    };
    assert_eq!(reason(Some(hook)).as_deref(), Some("loopback collector"));
    let exporter = busbar_contract::yaml::ValueExt::get(&tree, "export")
        .and_then(|export| busbar_contract::yaml::ValueExt::get(export, "otlp1"));
    assert_eq!(reason(exporter).as_deref(), Some("loopback collector"));
}

#[test]
fn legacy_secret_instances_name_their_module_without_rekeying_or_losing_settings() {
    use busbar_contract::yaml::{self, Value, ValueExt};
    let source = "store: {module: m}\nsecrets:\n  custom: {settings: {prefix: keep}, limits: {max_inflight: 3}, insecure_transport: true}\n  named: {module: actual, settings: {value: kept}}\n";
    let (written, _) = upgrade(source, &facts());
    let tree: Value = yaml::from_str(&written).unwrap();
    let custom = tree.at("secrets").at("custom");
    assert_eq!(custom.at("module").as_str(), Some("custom"));
    assert_eq!(custom.at("settings").at("prefix").as_str(), Some("keep"));
    assert_eq!(custom.at("limits").at("max_inflight").as_u64(), Some(3));
    assert_eq!(custom.at("insecure_transport").as_bool(), Some(true));
    assert_eq!(
        tree.at("secrets").at("named").at("module").as_str(),
        Some("actual")
    );
}

#[test]
fn ambiguous_legacy_secret_blocks_are_refused_without_writing() {
    let scratch = Scratch::new();
    let source = "store: {module: m}\nsecrets: {custom: {settings: {}, future: do-not-drop}}\n";
    let path = scratch.deployment(source);
    let refused = plan(&Inputs::new(&path, &facts(), &accept))
        .expect_err("unknown block fields cannot identify the legacy shape");
    assert_eq!(refused.word(), "CONFIG");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), source);
    assert!(!crate::backup_path(&path).exists());
}

#[test]
fn migration_does_not_synthesize_host_global_private_authority() {
    let (written, _) = upgrade(
        "store: {module: m}\nproviders: {local: {base_url: 'http://127.0.0.1:11434'}}\n",
        &facts(),
    );
    assert!(
        !written.contains("allow_destinations"),
        "private authority belongs to the declared registration"
    );
}

/// The 1.5.5 shipped sample's comment `allowed_pools omitted = ALL pools` is false in 1.6 (omitted
/// = no pools); the upgrade rewrites that exact phrase, inside a comment only. An operator's
/// differently worded comment, and the phrase inside a quoted value, stay byte for byte.
#[test]
fn only_the_shipped_pools_comment_is_rewritten() {
    let source = "listen: x\n\
                  store: {module: m, token: \"x # allowed_pools omitted = ALL pools\"}\n\
                  # allowed_pools omitted = all my pools\n\
                  # shipped:  { group: acme }   # allowed_pools omitted = ALL pools\n";
    let (written, _) = upgrade(source, &facts());
    assert!(
        written.contains("token: \"x # allowed_pools omitted = ALL pools\"}\n"),
        "a quoted value is not a comment: {written}"
    );
    assert!(
        written.contains("\n# allowed_pools omitted = all my pools\n"),
        "an operator's own comment is his: {written}"
    );
    assert!(
        written.contains(
            "\n# shipped:  { group: acme }   # allowed_pools omitted = NO pools (write [\"*\"] for all)\n"
        ),
        "the shipped sample's comment is corrected, the text before it untouched: {written}"
    );
}

/// The facts of a boot whose installed modules declare `fetch` positions (`D_ENDPOINT_PATH`): a store at
/// `/url`, a directory at `/issuer` and an exporter at `/url`.
fn fetching() -> Facts {
    let mut facts = facts();
    facts.moves.fetch_paths = [
        ("pg", "/url"),
        ("corp-oidc", "/issuer"),
        ("trace-out", "/url"),
    ]
    .into_iter()
    .map(|(word, pointer)| crate::FetchPaths {
        words: vec![word.to_owned()],
        pointers: vec![pointer.to_owned()],
    })
    .collect();
    facts
}

/// The report lines of a `private_reach` entry the upgrade wrote.
fn reach_lines(report: &[String]) -> Vec<&String> {
    report
        .iter()
        .filter(|line| line.contains(".private_reach was written by the migration"))
        .collect()
}

/// The `private_reach` list of the instance block at `path`, as text.
fn reach_of(written: &str, path: &[&str]) -> Option<Vec<String>> {
    use busbar_contract::yaml::{Value, ValueExt as _};
    let doc: Value = busbar_contract::yaml::from_str(written).expect("the written config parses");
    let block = path.iter().fold(&doc, |value, key| value.at(*key));
    let items = block.get("private_reach")?.as_sequence()?;
    Some(
        items
            .iter()
            .filter_map(|item| item.as_str().map(str::to_owned))
            .collect(),
    )
}

/// 1.5.5 dialled a plugin instance's private address with no setting; 1.6.0 reaches it only at an origin the
/// instance's `private_reach` names. The upgrade writes the origin of each private value at a declared `fetch`
/// position, in the canonical form the guard reads: an https issuer on a name that resolves private as
/// `https://host:443`, a database DSN as `tcp://host:port` (its userinfo never written or printed), a loopback
/// http exporter as `http://localhost:port`; one line and one audit row per entry.
#[test]
fn a_private_instance_origin_is_written_into_its_private_reach_and_audited() {
    let source = "listen: 127.0.0.1:8080\n\
                  store:\n  module: pg\n  settings:\n    url: postgres://app:s3cr3t-pw@10.0.0.5:5432/busbar\n\
                  identity-providers:\n  corp:\n    module: corp-oidc\n    settings:\n      \
                  issuer: https://idp.corp.internal/realms/x\n\
                  export:\n  traces:\n    module: trace-out\n    settings:\n      \
                  url: http://localhost:4318/v1/traces\n";
    let (written, report) = upgrade(source, &fetching());
    assert_eq!(
        reach_of(&written, &["store"]),
        Some(vec!["tcp://10.0.0.5:5432".to_owned()]),
        "{written}"
    );
    assert_eq!(
        reach_of(&written, &["identity-providers", "corp"]),
        Some(vec!["https://idp.corp.internal:443".to_owned()]),
        "{written}"
    );
    assert_eq!(
        reach_of(&written, &["export", "traces"]),
        Some(vec!["http://localhost:4318".to_owned()]),
        "{written}"
    );
    let lines = reach_lines(&report);
    assert_eq!(lines.len(), 3, "{report:?}");
    assert!(
        report
            .iter()
            .all(|line| !line.contains("s3cr3t-pw") && !line.contains("app:")),
        "never a userinfo: {report:?}"
    );
    let rows: Vec<_> = lines
        .iter()
        .map(|line| crate::carried_instance_audit(line))
        .collect();
    let action = crate::outbound_1_6::PRIVATE_REACH_ACTION;
    assert_eq!(
        rows,
        [
            Some((
                action,
                "instance:store:private_reach=tcp://10.0.0.5:5432".to_owned()
            )),
            Some((
                action,
                "instance:identity-providers.corp:private_reach=https://idp.corp.internal:443"
                    .to_owned()
            )),
            Some((
                action,
                "instance:export.traces:private_reach=http://localhost:4318".to_owned()
            )),
        ]
    );
    assert!(
        lines[1].contains("a name that resolves to a private or loopback address"),
        "{lines:?}"
    );
}

/// An entry the operator wrote is kept and never doubled (an equal origin in another spelling included); a
/// missing one is appended. An http value on a private address that is not loopback cannot be carried
/// (plaintext private reach is to loopback only): nothing is written and a line says to serve it over https. A
/// public host needs nothing.
#[test]
fn private_reach_is_merged_and_an_uncarriable_or_public_origin_writes_nothing() {
    let source = "listen: 127.0.0.1:8080\n\
                  store:\n  module: pg\n  settings:\n    url: postgres://10.0.0.5:5432/busbar\n  \
                  private_reach: [\"TCP://10.0.0.5:5432\"]\n\
                  identity-providers:\n  corp:\n    module: corp-oidc\n    settings:\n      \
                  issuer: https://idp.corp.internal/realms/x\n    private_reach:\n    \
                  - https://other.internal:8443\n\
                  export:\n  lan:\n    module: trace-out\n    settings:\n      \
                  url: http://10.0.0.7:4318/v1/traces\n  \
                  cloud:\n    module: trace-out\n    settings:\n      url: https://public.example/v1\n";
    let (written, report) = upgrade(source, &fetching());
    assert_eq!(
        reach_of(&written, &["store"]),
        Some(vec!["TCP://10.0.0.5:5432".to_owned()]),
        "{written}"
    );
    assert_eq!(
        reach_of(&written, &["identity-providers", "corp"]),
        Some(vec![
            "https://other.internal:8443".to_owned(),
            "https://idp.corp.internal:443".to_owned()
        ]),
        "{written}"
    );
    assert_eq!(reach_of(&written, &["export", "lan"]), None, "{written}");
    assert_eq!(reach_of(&written, &["export", "cloud"]), None, "{written}");
    assert_eq!(reach_lines(&report).len(), 1, "{report:?}");
    assert!(
        report.iter().any(|line| line
            .starts_with("export.lan.settings.url: an http URL to 10.0.0.7:4318")
            && line.contains("serve it over https://")),
        "{report:?}"
    );
}
