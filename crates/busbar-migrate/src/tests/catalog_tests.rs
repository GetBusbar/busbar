// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-ON-BOOT r41 §9 C1 red (w), the providers catalog step (§A3 1k, 5a2): the catalog 1.5.5
//! read is read, never written; when 1.6.0 needs another, it is written beside config.yaml as
//! `providers.busbar-1.6.yaml` with the source's mode, and config.yaml names it; a key 1.5.5
//! ignored is dropped with one report line; an unchanged catalog plans no file.

use std::cell::RefCell;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use crate::scratch::{facts, Scratch};
use crate::{plan, write, Facts, Inputs, Written};

const CATALOG: &str = "\
# upstreams
example:
  protocol: alpha
  base_url: https://api.example.com
  notes: billed monthly   # 1.5.5 ignored this
";

const CATALOG_1_6: &str = "\
# upstreams
example:
  protocol: alpha
  base_url: https://api.example.com
";

#[test]
fn a_conflicting_catalog_refuses_before_store_migration() {
    let scratch = Scratch::new();
    let path = scratch.config("listen: x\nstore: {module: sqlite}\n");
    scratch.file("providers.yaml", CATALOG);
    let target = scratch.file("providers.busbar-1.6.yaml", "other: {}\n");
    let refused = plan(&Inputs::new(&path, &facts(), &crate::scratch::accept)).unwrap_err();
    assert_eq!(refused.word(), "CONFIG");
    assert!(refused.to_string().contains("providers.busbar-1.6.yaml"));
    assert_eq!(std::fs::read_to_string(target).unwrap(), "other: {}\n");
    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        "listen: x\nstore: {module: sqlite}\n"
    );
}

/// Plan and write `config` in `scratch` with `facts`, recording the catalog the parse was handed.
fn upgrade(scratch: &Scratch, config: &str, facts: &Facts) -> (Vec<String>, Option<String>) {
    let path = scratch.config(config);
    let handed = RefCell::new(None);
    let check = |_: &str, catalog: Option<&str>| -> Result<(), String> {
        *handed.borrow_mut() = catalog.map(str::to_owned);
        Ok(())
    };
    let planned = plan(&Inputs::new(&path, facts, &check))
        .unwrap_or_else(|refusal| panic!("planned: {refusal}"));
    let report = planned.report().to_vec();
    assert_eq!(write(&planned, &check), Ok(Written::Stamped));
    (report, handed.into_inner())
}

#[test]
fn a_catalog_key_1_5_5_ignored_is_dropped_into_a_new_catalog() {
    let scratch = Scratch::new();
    let source = scratch.file("providers.yaml", CATALOG);
    #[cfg(unix)]
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (report, handed) = upgrade(&scratch, "listen: x\nstore: {module: sqlite}\n", &facts());
    assert_eq!(
        handed.as_deref(),
        Some(CATALOG_1_6),
        "the parse judges the new catalog"
    );
    let written = scratch.dir().join("providers.busbar-1.6.yaml");
    assert_eq!(std::fs::read_to_string(&written).unwrap(), CATALOG_1_6);
    // Windows has no mode bits: the new catalog takes the directory's inheritable ACEs.
    #[cfg(unix)]
    assert_eq!(
        std::fs::metadata(&written).unwrap().permissions().mode() & 0o7777,
        0o600,
        "the source's mode"
    );
    assert_eq!(
        std::fs::read_to_string(&source).unwrap(),
        CATALOG,
        "never written"
    );
    assert_eq!(
        std::fs::read_to_string(scratch.dir().join("config.yaml")).unwrap(),
        format!(
            "config_version: 1\nlisten: x\nproviders_file: providers.busbar-1.6.yaml\n{}store: \
             {{module: sqlite}}\n",
            crate::scratch::OPEN_CHAIN_1_5_5
        )
    );
    assert_eq!(
        report
            .iter()
            .filter(|line| line.contains("example.notes: removed (1.5.5 ignored this catalog key"))
            .count(),
        1,
        "{report:?}"
    );
}

#[test]
fn an_unchanged_catalog_plans_no_file() {
    let scratch = Scratch::new();
    scratch.file("providers.yaml", CATALOG_1_6);
    let (report, handed) = upgrade(
        &scratch,
        "listen: x\nauth: {chain: [keys]}\nstore: {module: sqlite}\n",
        &facts(),
    );
    assert_eq!(handed, None);
    // 1b always reports the overlay it looked for (package 2) and, from 1.5.5, where the log filter
    // now lives (UD-45); the chain itself changed nothing.
    assert!(
        report
            .iter()
            .all(|line| line.starts_with("overlay: ") || line == crate::LOG_SURFACE_LINE),
        "{report:?}"
    );
    assert!(!scratch.dir().join("providers.busbar-1.6.yaml").exists());
    assert_eq!(
        std::fs::read_to_string(scratch.dir().join("config.yaml")).unwrap(),
        "config_version: 1\nlisten: x\nauth: {chain: [keys]}\nstore: {module: sqlite}\n"
    );
}

/// `providers_file` selects the catalog (relative to config.yaml's directory) and, when a new one
/// is planned, is pointed at it in place.
#[test]
fn providers_file_selects_the_catalog_and_is_pointed_at_the_new_one() {
    let scratch = Scratch::new();
    std::fs::create_dir_all(scratch.dir().join("catalog")).unwrap();
    scratch.file("catalog/up.yaml", CATALOG);
    let (_, handed) = upgrade(
        &scratch,
        "providers_file: catalog/up.yaml # the fleet's\nstore: {module: sqlite}\n",
        &facts(),
    );
    assert_eq!(handed.as_deref(), Some(CATALOG_1_6));
    assert_eq!(
        std::fs::read_to_string(scratch.dir().join("config.yaml")).unwrap(),
        format!(
            "config_version: 1\n{}providers_file: providers.busbar-1.6.yaml # the fleet's\n{}store: \
             {{module: sqlite}}\n",
            crate::scratch::CARRIED_LISTEN,
            crate::scratch::OPEN_CHAIN_1_5_5
        )
    );
    assert_eq!(
        std::fs::read_to_string(scratch.dir().join("catalog/up.yaml")).unwrap(),
        CATALOG
    );
}

/// `BUSBAR_PROVIDERS` (relative to the working directory) outranks `providers_file`; the migration records it, so an unchanged selection is captured as an absolute `providers_file`.
#[test]
fn busbar_providers_selects_the_catalog_and_is_captured() {
    fn env(name: &str) -> Option<String> {
        (name == "BUSBAR_PROVIDERS").then(|| "fleet-providers.yaml".to_owned())
    }
    let scratch = Scratch::new();
    scratch.file("fleet-providers.yaml", CATALOG_1_6);
    scratch.file("providers.yaml", CATALOG);
    let facts = Facts {
        env,
        cwd: scratch.dir().to_path_buf(),
        ..facts()
    };
    let (report, handed) = upgrade(&scratch, "listen: x\nstore: {module: sqlite}\n", &facts);
    assert_eq!(handed, None, "the selected catalog is unchanged");
    let absolute = scratch.dir().join("fleet-providers.yaml");
    let written = std::fs::read_to_string(scratch.dir().join("config.yaml")).unwrap();
    assert!(
        written.contains(&format!("providers_file: {}\n", absolute.display())),
        "{written}"
    );
    assert!(
        report
            .iter()
            .any(|line| line.contains("still reads BUSBAR_PROVIDERS")),
        "{report:?}"
    );
}

/// A captured `providers_file` longer than the YAML emitter's 80-column fold width (a deep checkout or a
/// long TMPDIR, as on the protected push runner: pipeline 53360, macos-native 218608) is still written as
/// one plain `providers_file: <absolute>` line, never folded into a `>-` block scalar.
#[test]
fn a_long_captured_providers_file_is_written_on_one_plain_line() {
    const DEEP: &str = "a-checkout-directory-whose-name-alone-is-longer-than-the-fold-width/of-the-emitter/fleet-providers.yaml";
    fn env(name: &str) -> Option<String> {
        (name == "BUSBAR_PROVIDERS").then(|| DEEP.to_owned())
    }
    let scratch = Scratch::new();
    scratch.file(DEEP, CATALOG_1_6);
    scratch.file("providers.yaml", CATALOG);
    let facts = Facts {
        env,
        cwd: scratch.dir().to_path_buf(),
        ..facts()
    };
    let (_, handed) = upgrade(&scratch, "listen: x\nstore: {module: sqlite}\n", &facts);
    assert_eq!(handed, None, "the selected catalog is unchanged");
    let absolute = scratch.dir().join(DEEP);
    assert!(absolute.display().to_string().len() > 80);
    let written = std::fs::read_to_string(scratch.dir().join("config.yaml")).unwrap();
    assert!(
        written.contains(&format!("providers_file: {}\n", absolute.display())),
        "{written}"
    );
}

/// 1.5.5 refused to boot without its catalog: the same refusal, word for word; nothing written.
#[test]
fn a_missing_catalog_is_refused_as_1_5_5_refused_it() {
    let scratch = Scratch::new();
    let path = scratch.config("listen: x\nstore: {module: sqlite}\n");
    let refused = plan(&Inputs::new(&path, &facts(), &crate::scratch::accept)).unwrap_err();
    assert_eq!(refused.word(), "CONFIG");
    let text = refused.to_string();
    assert!(
        text.starts_with(&format!(
            "CONFIG: cannot read providers file '{}': ",
            scratch.dir().join("providers.yaml").display()
        )),
        "{text}"
    );
    assert!(
        text.ends_with("(set `providers_file:` in config.yaml, or BUSBAR_PROVIDERS)"),
        "{text}"
    );
    assert_eq!(scratch.names(), ["config.yaml"]);
}

#[test]
fn catalog_conflict_after_planning_refuses_before_record_conversion() {
    let scratch = Scratch::new();
    let path = scratch.config("listen: x\nstore: {module: sqlite}\n");
    scratch.file("providers.yaml", CATALOG);
    let plan = plan(&Inputs::new(&path, &facts(), &crate::scratch::accept)).unwrap();
    let target = scratch.file(super::FILE, "another catalog");
    let _held = crate::lock::Held::take(&path).unwrap();
    let result = crate::write_attempted(&plan, &[], &crate::scratch::accept, None, |_| {
        panic!("converted after catalog collision")
    });
    assert!(result.is_err());
    assert_eq!(std::fs::read_to_string(target).unwrap(), "another catalog");
}

#[test]
fn a_legacy_catalog_at_the_default_destination_stays_available_for_rollback() {
    let scratch = Scratch::new();
    let original = scratch.file(super::FILE, CATALOG);
    let (report, handed) = upgrade(
        &scratch,
        "providers_file: ./providers.busbar-1.6.yaml\nstore: {module: sqlite}\n",
        &facts(),
    );
    assert_eq!(handed.as_deref(), Some(CATALOG_1_6));
    assert_eq!(std::fs::read_to_string(original).unwrap(), CATALOG);
    let filename = "providers.busbar-1.6.migrated.yaml";
    assert_eq!(
        std::fs::read_to_string(scratch.dir().join(filename)).unwrap(),
        CATALOG_1_6
    );
    assert!(std::fs::read_to_string(scratch.dir().join("config.yaml"))
        .unwrap()
        .contains(filename));
    assert!(report.iter().any(|line| line.contains(filename)));
}

/// LIM-MAX_CATALOG_BYTES: a catalog of exactly 67,108,864 bytes is read, one byte more is refused.
#[test]
fn max_catalog_bytes_admits_n_and_refuses_n_plus_one() {
    const LIMIT: u64 = 67_108_864;
    assert_eq!(super::MAX_CATALOG_BYTES, LIMIT);
    let scratch = Scratch::new();
    let path = scratch.dir().join("providers.yaml");
    let sized = |len: u64| {
        std::fs::File::create(&path)
            .expect("a catalog")
            .set_len(len)
            .expect("sized");
        super::read(&path, "BUSBAR_PROVIDERS")
    };
    assert_eq!(sized(LIMIT).map(|text| text.len() as u64), Ok(LIMIT));
    let refused = sized(LIMIT + 1).unwrap_err();
    assert_eq!(refused.word(), "CONFIG");
    assert!(
        refused.to_string().contains("larger than 67108864 bytes"),
        "{refused}"
    );
}

/// Aikido 1349745091: the upgrade seals a credential it lifts from the 1.5.5 catalog, so that file is
/// a protected file of its own. When it is a link, a key beside its real target is refused at the plan
/// and at the write, before anything is sealed; a key in a directory of its own seals the credential.
#[cfg(unix)]
#[test]
fn a_recovery_key_beside_the_real_target_of_a_linked_catalog_is_refused_before_sealing() {
    let (scratch, real) = (Scratch::new(), Scratch::new());
    let path = scratch.config(
        "listen: x\nproviders:\n  example:\n    protocol: alpha\nstore: {module: sqlite}\n",
    );
    let target = real.file(
        "providers.yaml",
        "example:\n  protocol: alpha\n  base_url: https://alice:fixture@api.example.com\n",
    );
    std::os::unix::fs::symlink(target, scratch.dir().join("providers.yaml")).unwrap();
    let accept = crate::scratch::accept;
    let mut planned =
        plan(&Inputs::new(&path, &facts(), &accept)).expect("a key outside both directories");
    let key = real.dir().join("recovery");
    std::fs::write(&key, [0x55; 32]).unwrap();
    let beside = Facts {
        recovery_key_file: Some(key),
        ..facts()
    };

    let refused = plan(&Inputs::new(&path, &beside, &accept))
        .expect_err("the plan refuses a key beside the real catalog");
    let text = refused.to_string();
    assert!(text.contains("inside a protected directory"), "{text}");
    let custody = std::mem::replace(&mut planned.facts, beside);
    let refused =
        write(&planned, &accept).expect_err("the write refuses a key beside the real catalog");
    let text = refused.to_string();
    assert!(text.contains("inside a protected directory"), "{text}");
    assert_eq!(
        scratch.names(),
        ["config.yaml", "config.yaml.busbar-lock", "providers.yaml"],
        "nothing was sealed"
    );

    planned.facts = custody;
    assert_eq!(write(&planned, &accept), Ok(Written::Stamped));
    assert!(scratch
        .names()
        .iter()
        .any(|name| name.ends_with(".busbar-sealed")));
}

/// LIM-MAX_CATALOG_BYTES: a providers catalog of exactly MAX_CATALOG_BYTES bytes is read.
#[test]
fn lim_max_catalog_bytes_at_limit_accepted() {
    let scratch = Scratch::new();
    let path = scratch.dir().join("providers-at.yaml");
    let size = usize::try_from(super::MAX_CATALOG_BYTES).expect("fits");
    std::fs::write(&path, vec![b'a'; size]).expect("written");
    let read = super::read(&path, "BUSBAR_PROVIDERS_FILE");
    assert!(read.is_ok(), "a catalog of exactly the bound is read");
    assert_eq!(read.map(|text| text.len()).ok(), Some(size));
}

/// LIM-MAX_CATALOG_BYTES: a providers catalog one byte over MAX_CATALOG_BYTES is refused.
#[test]
fn lim_max_catalog_bytes_over_limit_refused() {
    let scratch = Scratch::new();
    let path = scratch.dir().join("providers-over.yaml");
    let size = usize::try_from(super::MAX_CATALOG_BYTES).expect("fits") + 1;
    std::fs::write(&path, vec![b'a'; size]).expect("written");
    match super::read(&path, "BUSBAR_PROVIDERS_FILE") {
        Err(crate::Refusal::Config(message)) => assert!(
            message.contains("larger than"),
            "the refusal names the size bound: {message}"
        ),
        other => panic!("a catalog one byte over the bound is refused, got {other:?}"),
    }
}
