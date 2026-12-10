// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATE-ON-BOOT r42 §9 C1 reds (a), (b), (c), (e), (r)(2), (u)(1) and (y)(1) for the config chain.

use std::cell::Cell;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use super::*;
use crate::scratch::{accept, facts, Scratch, CARRIED_LISTEN, OPEN_CHAIN_1_5_5};

/// A 1.5.5 deployment whose core sections 1.6.0 reads unchanged (it names its store: AGREED QM2
/// writes the block a store-less 1.5.5 config implied, which red (j) pins).
const CONFIG_1_5_5: &str = "\
# production gateway
listen: 0.0.0.0:8080   # data plane
admin_listen: '127.0.0.1:8081'

models:
  sonnet:
    provider: anthropic
store:
  module: sqlite
";

/// (c) a file stamped by a newer busbar is never planned.
#[test]
fn a_newer_stamp_is_refused_newer() {
    let scratch = Scratch::new();
    let path = scratch.config("config_version: 2\nlisten: x\n");
    let refused = plan(&Inputs::new(&path, &facts(), &accept)).unwrap_err();
    assert_eq!(refused, Refusal::Newer { found: 2 });
    assert!(refused.to_string().starts_with("NEWER: "), "{refused}");
    assert_eq!(scratch.names(), ["config.yaml"]);
}

#[test]
fn the_one_field_is_config_version() {
    assert_eq!(read_version(CONFIG_1_5_5), Ok(0));
    assert_eq!(read_version("config_version: 1\nlisten: x\n"), Ok(1));
    assert_eq!(read_version("listen: x\nconfig_version: 7\n"), Ok(7));
    assert_eq!(read_version("- a\n- b\n"), Ok(0));
    let refused = read_version("config_version: one\n").unwrap_err();
    assert_eq!(refused.word(), "CONFIG");
    assert_eq!(read_version("a: [\n").unwrap_err().word(), "CONFIG");
}

/// (a) and (u)(1): a 1.5.5 config is rewritten once, in place: `config_version: 1` is its first key,
/// every other byte is the operator's but the data listener's carried plaintext acceptance (UD-22: 1.5.5
/// served `0.0.0.0:8080` without TLS) and the open chain with its 1.5.5 reach (MIG-155-SHAPES: the
/// config has no `auth:`), and `config.yaml.1.5.5` holds the original bytes.
#[test]
fn a_1_5_5_config_is_stamped_once_in_place_with_its_backup() {
    let scratch = Scratch::new();
    let path = scratch.deployment(CONFIG_1_5_5);
    let seen = Cell::new(0);
    let check = |text: &str, catalog: Option<&str>| -> Result<(), String> {
        seen.set(seen.get() + 1);
        assert_eq!(read_version(text), Ok(CONFIG_FORMAT));
        assert_eq!(catalog, None, "the 1.5.5 catalog is kept as it is");
        Ok(())
    };
    let plan = plan(&Inputs::new(&path, &facts(), &check)).expect("planned");
    assert_eq!(seen.get(), 1, "plan runs the strict parse once");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        CONFIG_1_5_5,
        "plan writes nothing"
    );
    assert_eq!(scratch.names(), ["config.yaml", "providers.yaml"]);
    assert_eq!(write(&plan, &check), Ok(Written::Stamped));
    let written = std::fs::read_to_string(&path).unwrap();
    assert_eq!(
        written,
        format!(
            "# production gateway\nconfig_version: 1\nlisten: 0.0.0.0:8080   # data plane\n\
             {CARRIED_LISTEN}admin_listen: '127.0.0.1:8081'\n{OPEN_CHAIN_1_5_5}\nmodels:\n  \
             sonnet:\n    provider: anthropic\nstore:\n  module: sqlite\n"
        )
    );
    assert_eq!(crate::scratch::recovered(backup_path(&path)), CONFIG_1_5_5);
    assert_eq!(
        scratch.names(),
        [
            // 5c: the writable default overlay path is guarded (P), present or absent.
            "busbar-overlay.json",
            "config.yaml",
            "config.yaml.1.5.5",
            "config.yaml.1.5.5.overlay-index",
            "config.yaml.busbar-lock",
            "providers.yaml"
        ],
        "no temporary is left"
    );
    // A stamped file is never planned again.
    let again = super::plan(&Inputs::new(&path, &facts(), &accept)).unwrap_err();
    assert_eq!(again.word(), "CONFIG");
}

/// (b) a peer stamped config.yaml while this boot waited on the lock: nothing is written.
#[test]
fn a_config_stamped_by_a_peer_is_not_written_again() {
    let scratch = Scratch::new();
    let path = scratch.deployment(CONFIG_1_5_5);
    let plan = plan(&Inputs::new(&path, &facts(), &accept)).unwrap();
    let peer = patch::stamp(CONFIG_1_5_5, CONFIG_FORMAT).unwrap();
    std::fs::write(&path, &peer).unwrap();
    assert_eq!(write(&plan, &accept), Ok(Written::StampedByPeer));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), peer);
    let future = patch::stamp(CONFIG_1_5_5, CONFIG_FORMAT + 1).unwrap();
    std::fs::write(&path, &future).unwrap();
    assert_eq!(
        write(&plan, &accept),
        Err(Refusal::Newer {
            found: CONFIG_FORMAT + 1
        })
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), future);
    assert!(!backup_path(&path).exists());
}

/// 5R: config.yaml changed between the plan and the write (a running 1.5.5's admin write).
#[test]
fn a_config_changed_after_the_plan_is_a_live_writer() {
    let scratch = Scratch::new();
    let path = scratch.deployment(CONFIG_1_5_5);
    let plan = plan(&Inputs::new(&path, &facts(), &accept)).unwrap();
    let edited = format!("{CONFIG_1_5_5}groups: {{}}\n");
    std::fs::write(&path, &edited).unwrap();
    let refused = write(&plan, &accept).unwrap_err();
    assert_eq!(refused.word(), "LIVE_WRITER", "{refused}");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    assert!(!backup_path(&path).exists());
}

/// The strict parse refuses the planned document: its text, then the upgrade line; nothing written.
/// (`budget_period` is a 1.4.x key that no 1.5.5 marker names: it reaches the parse unchanged.)
#[test]
fn a_planned_document_the_strict_parse_refuses_is_config_with_the_upgrade_line() {
    let scratch = Scratch::new();
    let path = scratch.deployment("budget_period: month\nstore: {module: sqlite}\n");
    let refuse = |_: &str, _: Option<&str>| -> Result<(), String> {
        Err("config.yaml: unknown field `budget_period`".to_owned())
    };
    let refused = plan(&Inputs::new(&path, &facts(), &refuse)).unwrap_err();
    let text = refused.to_string();
    assert!(
        text.starts_with("CONFIG: config.yaml: unknown field `budget_period`\n"),
        "{text}"
    );
    assert!(text.ends_with(UPGRADE_FIRST), "{text}");
    assert_eq!(scratch.names(), ["config.yaml", "providers.yaml"]);
}

/// (r)(2): a backup present with other bytes is refused at 5R, nothing written.
#[test]
fn a_backup_with_other_bytes_refuses_the_write() {
    let scratch = Scratch::new();
    let path = scratch.deployment(CONFIG_1_5_5);
    let plan = plan(&Inputs::new(&path, &facts(), &accept)).unwrap();
    std::fs::write(backup_path(&path), "listen: elsewhere\n").unwrap();
    let refused = write(&plan, &accept).unwrap_err();
    assert_eq!(refused.word(), "CONFIG");
    assert!(
        refused.to_string().contains("config.yaml.1.5.5"),
        "{refused}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), CONFIG_1_5_5);
}

#[test]
fn a_conflicting_config_backup_refuses_before_store_migration() {
    let scratch = Scratch::new();
    let path = scratch.deployment(CONFIG_1_5_5);
    let backup = backup_path(&path);
    std::fs::write(&backup, "listen: elsewhere\n").unwrap();
    let refused = plan(&Inputs::new(&path, &facts(), &accept)).unwrap_err();
    assert_eq!(refused.word(), "CONFIG");
    assert!(refused.to_string().contains("config.yaml.1.5.5"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), CONFIG_1_5_5);
    assert_eq!(
        std::fs::read_to_string(backup).unwrap(),
        "listen: elsewhere\n"
    );
}

/// (e): a crash after the backup link and before the rename leaves the original config.yaml and an
/// identical backup; the next boot plans again and converges.
#[test]
fn a_crash_between_backup_and_rename_converges() {
    let scratch = Scratch::new();
    let path = scratch.deployment(CONFIG_1_5_5);
    std::fs::hard_link(&path, backup_path(&path)).unwrap();
    std::fs::write(
        scratch.dir().join("config.yaml.busbar-new.4194304"),
        "half written",
    )
    .unwrap();
    let plan = plan(&Inputs::new(&path, &facts(), &accept)).unwrap();
    assert_eq!(write(&plan, &accept), Ok(Written::Stamped));
    assert_eq!(read_version(&read_config(&path).unwrap()), Ok(1));
    assert_eq!(crate::scratch::recovered(backup_path(&path)), CONFIG_1_5_5);
    assert_eq!(
        scratch.names(),
        [
            "busbar-overlay.json",
            "config.yaml",
            "config.yaml.1.5.5",
            "config.yaml.1.5.5.overlay-index",
            "config.yaml.busbar-lock",
            "providers.yaml"
        ],
        "the dead holder's temporary is swept under the lock"
    );
}

/// (y)(1): the rewritten config.yaml keeps the source's mode, whatever the umask. Unix only:
/// Windows has no mode bits (the new file takes the directory's inheritable ACEs).
#[cfg(unix)]
#[test]
fn the_rewritten_config_keeps_the_source_mode() {
    for mode in [0o600, 0o640, 0o644] {
        let scratch = Scratch::new();
        let path = scratch.deployment(
            "listen: 0.0.0.0:8080\nstore:\n  module: postgres\n  url: postgres://u:pw@db/b\n",
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        let plan = plan(&Inputs::new(&path, &facts(), &accept)).unwrap();
        assert_eq!(write(&plan, &accept), Ok(Written::Stamped));
        let new_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(new_mode, mode, "config.yaml");
        let backup_mode = std::fs::metadata(backup_path(&path))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(backup_mode, mode, "config.yaml.1.5.5");
    }
}

/// (q) two gateways race on one directory: both plan the same 1.5.5 file; A's write holds the lock
/// (paused inside its re-run's strict parse) while B waits on it. A stamps; B, holding the lock
/// after it, re-reads the stamp and answers StampedByPeer (the seam then re-executes onto it).
/// config.yaml is stamped once and the backup holds the 1.5.5 bytes.
#[test]
fn two_gateways_race_and_the_second_finds_the_peer_stamp() {
    use std::sync::mpsc;
    use std::time::Duration;

    let scratch = Scratch::new();
    let path = scratch.deployment(CONFIG_1_5_5);
    let facts = facts();
    let inputs = Inputs::new(&path, &facts, &accept);
    let (plan_a, plan_b) = (plan(&inputs).unwrap(), plan(&inputs).unwrap());
    let (inside, paused) = mpsc::channel::<()>();
    let (resume, go) = mpsc::channel::<()>();
    std::thread::scope(|scope| {
        let plan_a = &plan_a;
        let a = scope.spawn(move || {
            let pause = |_: &str, _: Option<&str>| -> Result<(), String> {
                inside.send(()).expect("A reports it holds the lock");
                go.recv().expect("A is resumed");
                Ok(())
            };
            write(plan_a, &pause)
        });
        paused.recv().expect("A holds the lock, paused");
        let b = scope.spawn(|| write(&plan_b, &accept));
        std::thread::sleep(Duration::from_millis(600));
        assert!(!b.is_finished(), "B waits on the lock while A holds it");
        resume.send(()).expect("resume A");
        assert_eq!(a.join().expect("A"), Ok(Written::Stamped));
        assert_eq!(b.join().expect("B"), Ok(Written::StampedByPeer));
    });
    let stamped = std::fs::read_to_string(&path).unwrap();
    // A's planned document: the stamp, the data listener's carried acceptance (UD-22) and the open
    // chain with its 1.5.5 reach (MIG-155-SHAPES), once.
    assert_eq!(stamped, plan_a.planned());
    assert_eq!(
        stamped,
        patch::stamp(CONFIG_1_5_5, CONFIG_FORMAT)
            .unwrap()
            .replacen(
                "# data plane\n",
                &format!("# data plane\n{CARRIED_LISTEN}"),
                1
            )
            .replacen(
                "'127.0.0.1:8081'\n",
                &format!("'127.0.0.1:8081'\n{OPEN_CHAIN_1_5_5}"),
                1
            )
    );
    assert_eq!(stamped.matches("config_version").count(), 1);
    assert_eq!(crate::scratch::recovered(backup_path(&path)), CONFIG_1_5_5);
    assert_eq!(
        scratch.names(),
        [
            "busbar-overlay.json",
            "config.yaml",
            "config.yaml.1.5.5",
            "config.yaml.1.5.5.overlay-index",
            "config.yaml.busbar-lock",
            "providers.yaml"
        ]
    );
}

/// §3 step 2: the boot reads the planned config.yaml in place of the file, and only that file.
#[test]
fn the_plan_holds_the_planned_config_for_its_own_path_only() {
    let scratch = Scratch::new();
    let path = scratch.deployment(CONFIG_1_5_5);
    let plan = plan(&Inputs::new(&path, &facts(), &accept)).unwrap();
    assert_eq!(plan.held(&path), Some(plan.planned()));
    assert_eq!(read_version(plan.held(&path).unwrap()), Ok(CONFIG_FORMAT));
    assert_eq!(plan.held(&scratch.dir().join("providers.yaml")), None);
    assert_eq!(plan.held(&backup_path(&path)), None);
}

/// (sz2) in this crate: `plan` and `write` each count one entry, and nothing else is entered.
#[test]
fn plan_and_write_are_entered_once_each() {
    let scratch = Scratch::new();
    let path = scratch.deployment(CONFIG_1_5_5);
    let before = counted::entries();
    let plan = plan(&Inputs::new(&path, &facts(), &accept)).unwrap();
    assert_eq!(write(&plan, &accept), Ok(Written::Stamped));
    let after = counted::entries();
    assert_eq!(after.plan - before.plan, 1);
    assert_eq!(after.write - before.write, 1);
    assert_eq!(after.probe, before.probe);
    assert_eq!(after.write_back, before.write_back);
    assert_eq!(after.other, before.other);
}

/// The stamped document a 1.6.0 config.yaml is, as 5W finds it.
const STAMPED: &str = "\
config_version: 1
# production gateway
listen: 0.0.0.0:8080
store:
  module: sqlite
  settings: {path: /var/lib/busbar/busbar.db}   # 1.5.5 key
";

/// A settled bag as the plugin's open returned it, filed by the patch writer: here one span.
fn settle(text: &str) -> Result<String, Refusal> {
    Ok(text.replacen(
        "{path: /var/lib/busbar/busbar.db}   # 1.5.5 key",
        "{db_path: /var/lib/busbar/busbar.db}   # 1.5.5 key",
        1,
    ))
}

/// 5W: the settled bag is written back in place, under the lock, keeping config.yaml's mode; the
/// stamp is unchanged and no backup is made. (The mode leg is Unix-only: Windows has no mode bits.)
#[test]
fn a_settled_bag_is_written_back_on_a_stamped_boot() {
    let scratch = Scratch::new();
    let path = scratch.config(STAMPED);
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
    let seen = digest(STAMPED);
    assert_eq!(write_back(&path, &seen, &settle), Ok(WroteBack::Written));
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        settle(STAMPED).unwrap()
    );
    #[cfg(unix)]
    {
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o640);
    }
    assert_eq!(scratch.names(), ["config.yaml"]);
}

/// 5W on Windows: config.yaml is locked (a mandatory `LockFileEx` lock) on the file itself, read
/// through that handle, and replaced by rename while the lock is held; afterwards the new bytes
/// read back through the path and the lock is released (another holder takes it at once).
#[cfg(windows)]
#[test]
fn on_windows_a_write_back_renames_over_the_locked_config_and_releases_it() {
    let scratch = Scratch::new();
    let path = scratch.config(STAMPED);
    assert_eq!(
        write_back(&path, &digest(STAMPED), &settle),
        Ok(WroteBack::Written)
    );
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        settle(STAMPED).unwrap()
    );
    assert_eq!(scratch.names(), ["config.yaml"]);
    let again = lock::Held::take_config_within(&path, std::time::Duration::from_millis(300))
        .expect("the lock was released");
    assert_eq!(again.read_config(&path), Ok(settle(STAMPED).unwrap()));
}

/// 5W: config.yaml changed since step 1 read it (an operator edit): nothing is written.
#[test]
fn a_write_back_onto_changed_bytes_writes_nothing() {
    let scratch = Scratch::new();
    let path = scratch.config(STAMPED);
    let seen = digest(STAMPED);
    let edited = format!("{STAMPED}groups: {{}}\n");
    std::fs::write(&path, &edited).unwrap();
    assert_eq!(write_back(&path, &seen, &settle), Ok(WroteBack::Changed));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
}

/// 5W: equal bytes are not written (the file is the same inode; the inode leg is Unix-only, as
/// std has no inode on Windows: there the bytes and the directory are unchanged).
#[test]
fn an_unchanged_write_back_writes_nothing() {
    let scratch = Scratch::new();
    let path = scratch.config(STAMPED);
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&path).unwrap().ino()
    };
    let same = |text: &str| -> Result<String, Refusal> { Ok(text.to_owned()) };
    assert_eq!(
        write_back(&path, &digest(STAMPED), &same),
        Ok(WroteBack::Unchanged)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(&path).unwrap().ino(), inode);
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), STAMPED);
    assert_eq!(scratch.names(), ["config.yaml"]);
}

/// 5W never drops or changes the stamp: such an edit is refused and nothing is written.
#[test]
fn a_write_back_that_loses_the_stamp_is_refused() {
    let scratch = Scratch::new();
    let path = scratch.config(STAMPED);
    let unstamp =
        |text: &str| -> Result<String, Refusal> { Ok(text.replacen("config_version: 1\n", "", 1)) };
    let refused = write_back(&path, &digest(STAMPED), &unstamp).unwrap_err();
    assert_eq!(refused.word(), "CONFIG");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), STAMPED);
}

/// UD-22: nothing is written, and no BUSBAR-3172 line reported, for a listener with TLS, one whose acceptance
/// the operator wrote (kept as written), one bound only to loopback (it boots with its warning), or an address
/// 1.5.5 could not have bound.
#[test]
fn a_plaintext_listener_that_needs_no_carried_acceptance_gets_nothing() {
    use busbar_contract::yaml::ValueExt as _;
    for source in [
        "listen: 127.0.0.1:8080\n",
        "listen: '[::1]:8080'\n",
        "listen: '[::ffff:127.0.0.1]:8080'\n",
        "listen: 0.0.0.0:8080\ntls: { cert: { file: c.pem }, key: { file: k.pem } }\n",
        "listen: 0.0.0.0:8080\nlisten_insecure_transport: { accept: [plaintext], reason: \"TLS ends at the LB\" }\n",
        "listen: x\n",
    ] {
        let (_, doc, report) = planned_plaintext(source);
        assert!(plaintext_lines(&report).is_empty(), "{source:?}: {report:?}");
        assert!(
            doc.get("admin_listen_insecure_transport").is_none(),
            "{source:?}: {doc:?}"
        );
        let kept = doc
            .get("listen_insecure_transport")
            .and_then(|accepted| accepted.get("reason"))
            .and_then(|reason| reason.as_str());
        assert!(
            kept.is_none() || kept == Some("TLS ends at the LB"),
            "{source:?}: {doc:?}"
        );
    }
}

/// UD-22: a name is never judged loopback by its spelling, so 1.5.5's `localhost` listener is carried; an
/// absent `listen` is 1.5.5's default, 0.0.0.0:8080; an exposed admin listener 1.5.5 ran token-only
/// (`admin_require_mtls: false`) is carried too, one line per listener.
#[test]
fn each_network_plaintext_listener_is_carried_with_one_line() {
    use busbar_contract::yaml::ValueExt as _;
    for (source, address) in [
        ("listen: localhost:8080\n", "localhost:8080"),
        ("listen: 10.0.0.5:8080\n", "10.0.0.5:8080"),
        ("store: { module: sqlite }\n", "0.0.0.0:8080"),
    ] {
        let (_, doc, report) = planned_plaintext(source);
        assert!(doc.get("listen_insecure_transport").is_some(), "{doc:?}");
        let lines = plaintext_lines(&report);
        assert_eq!(lines.len(), 1, "{source:?}: {report:?}");
        assert!(
            lines[0].contains(&format!("`listen` {address} has no TLS")),
            "{lines:?}"
        );
    }
    let (_, doc, report) = planned_plaintext(
        "listen: 0.0.0.0:8080\nadmin_listen: 0.0.0.0:8081\nadmin_require_mtls: false\n",
    );
    for key in [
        "listen_insecure_transport",
        "admin_listen_insecure_transport",
    ] {
        assert_eq!(
            doc.get(key)
                .and_then(|accepted| accepted.get("reason"))
                .and_then(|reason| reason.as_str()),
            Some(CARRIED_LISTENER_REASON),
            "{key}: {doc:?}"
        );
    }
    let lines = plaintext_lines(&report);
    assert_eq!(lines.len(), 2, "{report:?}");
    assert!(lines[1]
        .starts_with("BUSBAR-3172: admin_listen_insecure_transport was written by the migration"));
}

/// UD-22: each carried listener line maps to one audit row, the listener's resource and never its address
/// or reason; any other line maps to none.
#[test]
fn a_carried_plaintext_listener_line_is_one_audit_row() {
    let (_, _, report) = planned_plaintext(
        "listen: 0.0.0.0:8080\nadmin_listen: 0.0.0.0:8081\nadmin_require_mtls: false\n",
    );
    let rows: Vec<(&str, String)> = report
        .iter()
        .filter_map(|line| carried_listener_audit(line))
        .collect();
    assert_eq!(
        rows,
        [
            (
                LISTENER_ACCEPTED_ACTION,
                "listener:listen:accept=plaintext".to_owned()
            ),
            (
                LISTENER_ACCEPTED_ACTION,
                "listener:admin_listen:accept=plaintext".to_owned()
            ),
        ],
        "{report:?}"
    );
    assert_eq!(
        LISTENER_ACCEPTED_ACTION,
        "migrate.insecure_transport_accepted"
    );
    assert_eq!(
        carried_listener_audit("BUSBAR-3172: `listen` 0.0.0.0:8080 has no TLS"),
        None
    );
    assert_eq!(
        carried_listener_audit(
            "BUSBAR-3408: listen_insecure_transport was written by the migration"
        ),
        None
    );
}

/// UD-45: an upgrade from 1.5.5 says once that RUST_LOG is no longer read and names `log:` and
/// `--log`; nothing in the document is rewritten for it.
#[test]
fn the_upgrade_report_says_once_where_the_log_filter_lives() {
    let (text, _, report) = planned_plaintext("listen: 127.0.0.1:8080\n");
    let lines: Vec<&String> = report
        .iter()
        .filter(|line| line.contains("RUST_LOG"))
        .collect();
    assert_eq!(lines, [&LOG_SURFACE_LINE.to_owned()], "{report:?}");
    assert!(LOG_SURFACE_LINE.contains("`log: <filter>`"));
    assert!(LOG_SURFACE_LINE.contains("--log"));
    assert!(!text.lines().any(|line| line.starts_with("log:")), "{text}");
}

/// The planned text of `source` (a 1.5.5 config.yaml), that text parsed, and the plan's report.
fn planned_plaintext(source: &str) -> (String, busbar_contract::yaml::Value, Vec<String>) {
    let scratch = Scratch::new();
    let path = scratch.deployment(source);
    let plan = plan(&Inputs::new(&path, &facts(), &accept)).expect("planned");
    let doc = patch::document(plan.planned()).expect("the planned document parses");
    (plan.planned().to_owned(), doc, plan.report().to_vec())
}

/// The BUSBAR-3172 report lines of a plan.
fn plaintext_lines(report: &[String]) -> Vec<&String> {
    report
        .iter()
        .filter(|line| line.starts_with("BUSBAR-3172: "))
        .collect()
}

/// UD-22 (owner, 19 Nov 17:09): 1.5.5 served a network listener without TLS in plaintext. The upgrade WRITES
/// that listener's acceptance, with the fixed reason that says the upgrade carried it from 1.5.5, and reports
/// one BUSBAR-3172 warning per listener it wrote; the migrated file then boots. The default admin listener
/// (127.0.0.1:8081) is loopback: nothing is written for it.
#[test]
fn a_1_5_5_network_plaintext_listener_gains_its_acceptance_and_a_warning() {
    use busbar_contract::yaml::ValueExt as _;
    let (text, doc, report) = planned_plaintext("listen: 0.0.0.0:8080\n");
    let accepted = doc
        .get("listen_insecure_transport")
        .unwrap_or_else(|| panic!("the acceptance is written: {doc:?}"));
    assert_eq!(
        accepted
            .get("accept")
            .and_then(|accept| accept.as_sequence())
            .map(|words| words.iter().filter_map(|w| w.as_str()).collect::<Vec<_>>()),
        Some(vec!["plaintext"])
    );
    assert_eq!(
        accepted.get("reason").and_then(|reason| reason.as_str()),
        Some(CARRIED_LISTENER_REASON)
    );
    assert!(
        CARRIED_LISTENER_REASON.contains("1.5.5") && CARRIED_LISTENER_REASON.contains("upgrade"),
        "the reason says the upgrade carried it from 1.5.5"
    );
    assert!(
        CARRIED_LISTEN.contains(&format!("  reason: {CARRIED_LISTENER_REASON}\n")),
        "the writer emits the reason as one plain line"
    );
    assert!(
        text.contains(CARRIED_LISTEN),
        "as written in the planned text: {text}"
    );
    assert!(
        doc.get("admin_listen_insecure_transport").is_none(),
        "the loopback admin listener gets nothing: {doc:?}"
    );
    let lines = plaintext_lines(&report);
    assert_eq!(lines.len(), 1, "{report:?}");
    assert!(
        lines[0].starts_with("BUSBAR-3172: listen_insecure_transport was written by the migration"),
        "{lines:?}"
    );
    assert!(lines[0].contains("`listen` 0.0.0.0:8080"), "{lines:?}");

    // The migrated file boots: its acceptance resolves and no listener is refused.
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        &text,
        &busbar_kernel::config::Grammar::empty(),
    )
    .expect("the migrated document parses");
    let cfg = busbar_kernel::config::resolve(&deploy, &std::collections::HashMap::new())
        .expect("the migrated document resolves");
    assert!(cfg.listener_acceptances.listen.is_some());
    assert!(
        busbar_kernel::config::listener_acceptance::refusals(&cfg).is_empty(),
        "the migrated file boots"
    );
}

#[test]
fn conflicting_backup_created_during_conversion_preserves_source_and_cleans_stage() {
    let scratch = Scratch::new();
    let path = scratch.deployment(CONFIG_1_5_5);
    let plan = plan(&Inputs::new(&path, &facts(), &accept)).unwrap();
    let backup = backup_path(&path);
    let _held = crate::lock::Held::take(&path).unwrap();
    let result = crate::write_attempted(&plan, &[], &accept, None, |_| {
        std::fs::write(&backup, "another backup").unwrap();
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(std::fs::read_to_string(&path).unwrap(), CONFIG_1_5_5);
    assert_eq!(std::fs::read_to_string(backup).unwrap(), "another backup");
    assert!(!crate::files::sibling(&path, &format!(".busbar-new.{}", std::process::id())).exists());
}

/// LIM-MAX_CONFIG_BYTES: a config.yaml of exactly 16,777,216 bytes is read, one byte more is refused.
#[test]
fn max_config_bytes_admits_n_and_refuses_n_plus_one() {
    const LIMIT: u64 = 16_777_216;
    assert_eq!(crate::MAX_CONFIG_BYTES, LIMIT);
    let scratch = Scratch::new();
    let path = scratch.config("");
    let sized = |len: u64| {
        std::fs::File::create(&path)
            .expect("a config")
            .set_len(len)
            .expect("sized");
        crate::read_config(&path)
    };
    assert_eq!(sized(LIMIT).map(|text| text.len() as u64), Ok(LIMIT));
    let refused = sized(LIMIT + 1).unwrap_err();
    assert_eq!(refused.word(), "CONFIG");
    assert!(
        refused
            .to_string()
            .contains("is larger than 16777216 bytes"),
        "{refused}"
    );
}

/// A 1.5.5 config.yaml that is a link into another directory: the link's scratch directory, the
/// target's, and config.yaml's path in the first.
#[cfg(unix)]
fn linked_deployment() -> (Scratch, Scratch, PathBuf) {
    let (linked, real) = (Scratch::new(), Scratch::new());
    let path = linked.deployment(CONFIG_1_5_5);
    std::fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(real.config(CONFIG_1_5_5), &path).unwrap();
    (linked, real, path)
}

/// A recovery key planted beside `dir`'s files, and the facts that name it.
#[cfg(unix)]
fn key_in(dir: &Scratch) -> (PathBuf, Facts) {
    let key = dir.dir().join("recovery");
    std::fs::write(&key, [0x55; 32]).unwrap();
    let facts = Facts {
        recovery_key_file: Some(key.clone()),
        ..facts()
    };
    (key, facts)
}

/// Aikido 1349745091: the plan (boot's step 1 and `--validate`) judges the named recovery key by
/// config.yaml itself, links resolved, and the refusal says where the key is.
#[cfg(unix)]
#[test]
fn a_plan_refuses_a_recovery_key_beside_the_real_target_of_a_linked_config() {
    let (linked, real, path) = linked_deployment();
    let (_key, beside) = key_in(&real);
    let refused = plan(&Inputs::new(&path, &beside, &accept))
        .expect_err("a key beside the real config.yaml is in a protected directory");
    assert_eq!(refused.word(), "CONFIG");
    let text = refused.to_string();
    assert!(text.contains("inside a protected directory"), "{text}");
    assert_eq!(linked.names(), ["config.yaml", "providers.yaml"]);
}

/// Aikido 1349745091: step 5 refuses the same key before it seals or replaces anything; the link is
/// still a link. With the key in a directory of its own the linked deployment upgrades and restores.
#[cfg(unix)]
#[test]
fn a_write_refuses_a_recovery_key_beside_the_real_target_before_sealing() {
    let (linked, real, path) = linked_deployment();
    let mut planned = plan(&Inputs::new(&path, &facts(), &accept)).expect("planned");
    let (_key, beside) = key_in(&real);
    let custody = std::mem::replace(&mut planned.facts, beside);
    let refused = write(&planned, &accept)
        .expect_err("a key beside the real config.yaml is in a protected directory");
    let text = refused.to_string();
    assert!(text.contains("inside a protected directory"), "{text}");
    assert!(path.is_symlink(), "config.yaml was not replaced");
    assert_eq!(
        linked.names(),
        ["config.yaml", "config.yaml.busbar-lock", "providers.yaml"],
        "nothing was sealed"
    );

    planned.facts = custody;
    assert_eq!(write(&planned, &accept), Ok(Written::Stamped));
    restore_original(&path, &crate::scratch::recovery_key()).expect("restored");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), CONFIG_1_5_5);
}

/// `--restore` judges the key by config.yaml too: a config.yaml linked again after the upgrade
/// keeps the directory of its target protected, and a key in a directory of its own restores it.
#[cfg(unix)]
#[test]
fn a_restore_refuses_a_recovery_key_beside_the_real_target_of_a_linked_config() {
    let (_linked, real, path) = linked_deployment();
    let custody = Scratch::new();
    let (key, outside) = key_in(&custody);
    let planned = plan(&Inputs::new(&path, &outside, &accept)).expect("planned");
    assert_eq!(write(&planned, &accept), Ok(Written::Stamped));
    let stamped = real.dir().join("config.yaml");
    std::fs::rename(&path, &stamped).unwrap();
    std::os::unix::fs::symlink(&stamped, &path).unwrap();
    // The same key bytes, beside the real config.yaml.
    let (beside, _) = key_in(&real);

    let refused = restore_original(&path, &beside)
        .expect_err("a key beside the real config.yaml is in a protected directory");
    let text = refused.to_string();
    assert!(text.contains("inside a protected directory"), "{text}");
    assert!(path.is_symlink(), "config.yaml was not replaced");
    restore_original(&path, &key).expect("a key outside every protected directory restores");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), CONFIG_1_5_5);
}

/// The planned config.yaml, parsed, and the report, of a 1.5.5 deployment whose providers catalog is `catalog`
/// and whose config.yaml deploys `providers` (the block's entries, indented two spaces) for the model `m`.
fn planned_catalog(catalog: &str, providers: &str) -> (busbar_contract::yaml::Value, Vec<String>) {
    let scratch = Scratch::new();
    scratch.file("providers.yaml", catalog);
    let path = scratch.deployment(&format!(
        "auth: {{chain: [keys]}}\nstore: {{module: sqlite}}\nproviders:\n{providers}\
         models:\n  m: {{ provider: p }}\n"
    ));
    let mut facts = facts();
    facts.catalog_keys.push("token_url".to_owned());
    let plan = plan(&Inputs::new(&path, &facts, &accept)).expect("planned");
    let doc = patch::document(plan.planned()).expect("the planned document parses");
    (doc, plan.report().to_vec())
}

/// The mark of the report line of an `allow_private` the upgrade wrote.
const ALLOW_PRIVATE_MARK: &str = ".allow_private was written by the migration";

/// 1.6.0 reaches a private or loopback address for a provider whose endpoint comes only from a providers
/// catalog only when config.yaml sets `providers.<p>.allow_private`; 1.5.5 reached it with no setting. The
/// upgrade WRITES `allow_private: true` for a provider whose catalog `base_url` host is private or loopback
/// (RFC 1918, loopback, `localhost`, `::1`, unique-local) and says so in one report line.
#[test]
fn a_catalog_only_private_provider_gains_allow_private_and_one_line() {
    use busbar_contract::yaml::{Value, ValueExt as _};
    for url in [
        "http://127.0.0.1:11434",
        "http://localhost:11434",
        "http://[::1]:11434",
        "http://10.0.0.5:8000",
        "http://192.168.1.2:8000",
        "http://172.16.0.9:8000",
        "http://[fd00::5]:8000",
        "https://10.0.0.5:443",
    ] {
        let (doc, report) = planned_catalog(
            &format!("p: {{ protocol: openai, base_url: \"{url}\" }}\n"),
            "  p:\n    api_key: none\n",
        );
        assert_eq!(
            doc.at("providers").at("p").get("allow_private"),
            Some(&Value::Bool(true)),
            "{url}: {doc:?}"
        );
        let lines: Vec<&String> = report
            .iter()
            .filter(|line| line.contains(ALLOW_PRIVATE_MARK))
            .collect();
        assert_eq!(lines.len(), 1, "{url}: {report:?}");
        assert!(
            lines[0].starts_with("providers.p.allow_private was written by the migration"),
            "{lines:?}"
        );
    }
}

/// Nothing is written for a public host, nor for cloud metadata or link-local, which stay refused whatever
/// is written, whether the catalog or config.yaml states it or a name answers with it; and an entry with its
/// own `allow_private` is the operator's. An operator-written private `base_url` is no consent in 1.6.0 (owner
/// ruling): it gains the key as a catalog one does.
#[test]
fn allow_private_is_written_for_nothing_else() {
    use busbar_contract::yaml::{Value, ValueExt as _};
    let quiet = |catalog_url: &str, entry: &str| {
        let (doc, report) = planned_catalog(
            &format!("p: {{ protocol: openai, base_url: \"{catalog_url}\" }}\n"),
            entry,
        );
        assert!(
            report.iter().all(|line| !line.contains(ALLOW_PRIVATE_MARK)),
            "{catalog_url} {entry:?}: {report:?}"
        );
        doc
    };
    for url in [
        "https://api.example.com",
        "http://203.0.113.9:80",
        "http://169.254.169.254",
        "http://169.254.10.10:80",
        "http://metadata.google.internal",
        "http://[fe80::1]:80",
        "https://public.example",
        "http://meta.example:80",
    ] {
        let doc = quiet(url, "  p:\n    api_key: none\n");
        assert!(doc.at("providers").at("p").get("allow_private").is_none());
        // Written in config.yaml over a private catalog entry: the configured one is judged.
        let doc = quiet(
            "http://127.0.0.1:11434",
            &format!("  p:\n    api_key: none\n    base_url: {url}\n"),
        );
        assert!(doc.at("providers").at("p").get("allow_private").is_none());
    }
    let doc = quiet(
        "http://127.0.0.1:11434",
        "  p:\n    api_key: none\n    allow_private: false\n    base_url: http://10.0.0.5:8000\n",
    );
    assert_eq!(
        doc.at("providers").at("p").get("allow_private"),
        Some(&Value::Bool(false))
    );
    let (doc, _) = planned_catalog(
        "p: { protocol: openai, base_url: \"http://127.0.0.1:11434\" }\n",
        "  p:\n    api_key: none\n    base_url: http://127.0.0.1:9\n",
    );
    assert_eq!(
        doc.at("providers").at("p").get("allow_private"),
        Some(&Value::Bool(true)),
        "an operator-written private base_url is no consent: {doc:?}"
    );
}

/// 1.6.0 reaches a private address for a provider only under `allow_private`, whoever wrote its URL: a
/// config.yaml `base_url` or `token_url` at a private literal, `localhost`, or a name the name service answers
/// privately (and a catalog name so answered) gains `allow_private: true`. Its line names the configured or the
/// catalog field and, for a name, that it resolves private; its audit row names the provider and the field.
#[test]
fn an_operator_written_private_url_gains_allow_private_and_an_audit_row() {
    use busbar_contract::yaml::{Value, ValueExt as _};
    let public = "p: { protocol: openai, base_url: \"https://api.example.com\" }\n";
    let named = "a name that resolves to a private or loopback address";
    for (catalog, entry, field, words) in [
        (
            public,
            "base_url: http://10.0.0.5:8000/v1",
            "base_url",
            "its configured base_url (10.0.0.5:8000) is a private or loopback address".to_owned(),
        ),
        (
            public,
            "base_url: http://localhost:11434",
            "base_url",
            "its configured base_url (localhost:11434) is a private or loopback address".to_owned(),
        ),
        (
            public,
            "base_url: http://ollama.internal:11434",
            "base_url",
            format!("its configured base_url (ollama.internal:11434) is {named}"),
        ),
        (
            public,
            "token_url: https://idp.corp.internal/token",
            "token_url",
            format!("its configured token_url (idp.corp.internal) is {named}"),
        ),
        (
            "p: { protocol: openai, base_url: \"http://ollama.internal:11434\" }\n",
            "protocol: openai",
            "base_url",
            format!("its catalog base_url (ollama.internal:11434) is {named}"),
        ),
    ] {
        let (doc, report) =
            planned_catalog(catalog, &format!("  p:\n    api_key: none\n    {entry}\n"));
        assert_eq!(
            doc.at("providers").at("p").get("allow_private"),
            Some(&Value::Bool(true)),
            "{entry}: {doc:?}"
        );
        let lines: Vec<&String> = report
            .iter()
            .filter(|line| line.contains(ALLOW_PRIVATE_MARK))
            .collect();
        assert_eq!(lines.len(), 1, "{entry}: {report:?}");
        assert!(lines[0].contains(&words), "{lines:?}");
        assert_eq!(
            crate::carried_provider_audit(lines[0]),
            Some((
                crate::outbound_1_6::PRIVATE_REACH_ACTION,
                format!("provider:p:allow_private=true:{field}")
            )),
            "{entry}"
        );
    }
}

/// A provider whose catalog `base_url` is public but whose catalog `token_url` is private or loopback is
/// reached at that address too (1.5.5 fetched its tokens there with no setting): the upgrade writes
/// `allow_private: true` and the report line names `token_url` as the origin. Nothing is written when
/// the token_url is public, metadata or link-local, or when the entry states its own public `token_url`; an
/// entry that states only its own public `base_url` still fetches its tokens from the catalog's private one.
#[test]
fn a_private_catalog_token_url_gains_allow_private_and_names_its_origin() {
    use busbar_contract::yaml::{Value, ValueExt as _};
    let catalog = |token_url: &str| {
        format!(
            "p: {{ protocol: openai, base_url: \"https://api.example.com\", auth: \
             oauth-client-credentials, token_url: \"{token_url}\" }}\n"
        )
    };
    let entry = "  p:\n    api_key: none\n";
    for token_url in ["http://127.0.0.1:7/token", "https://10.0.0.5:8443/token"] {
        let (doc, report) = planned_catalog(&catalog(token_url), entry);
        assert_eq!(
            doc.at("providers").at("p").get("allow_private"),
            Some(&Value::Bool(true)),
            "{token_url}: {doc:?}"
        );
        let lines: Vec<&String> = report
            .iter()
            .filter(|line| line.contains(ALLOW_PRIVATE_MARK))
            .collect();
        assert_eq!(lines.len(), 1, "{token_url}: {report:?}");
        assert!(lines[0].contains("its catalog token_url ("), "{lines:?}");
    }
    let quiet = |catalog: &str, entry: &str| {
        let (doc, report) = planned_catalog(catalog, entry);
        assert!(
            report.iter().all(|line| !line.contains(ALLOW_PRIVATE_MARK)),
            "{catalog} {entry:?}: {report:?}"
        );
        assert!(doc.at("providers").at("p").get("allow_private").is_none());
    };
    for token_url in [
        "https://login.example.com/token",
        "http://169.254.169.254/token",
        "http://[fe80::1]:80/token",
    ] {
        quiet(&catalog(token_url), entry);
    }
    quiet(
        &catalog("http://127.0.0.1:7/token"),
        "  p:\n    api_key: none\n    token_url: https://login.example.com/token\n",
    );
    let (doc, report) = planned_catalog(
        &catalog("http://127.0.0.1:7/token"),
        "  p:\n    api_key: none\n    base_url: https://api.example.com\n",
    );
    assert_eq!(
        doc.at("providers").at("p").get("allow_private"),
        Some(&Value::Bool(true)),
        "{doc:?}"
    );
    assert!(
        report
            .iter()
            .any(|line| line.contains(ALLOW_PRIVATE_MARK)
                && line.contains("its catalog token_url (")),
        "{report:?}"
    );
}

/// docs/migration-1.6.md "Who converts what": core's own records (keys, ledger, usage, audit) are
/// converted by core through the opened store at the upgrade boot, "after the config plan and
/// before the config write". Step 5 (the write the converting boot runs, `write_with_records`)
/// re-plans and judges the planned document, then runs the record conversion while config.yaml
/// still holds the 1.5.5 bytes, and stamps config.yaml only once the conversion returned. A
/// refused conversion leaves config.yaml exactly as the operator wrote it.
#[test]
fn record_conversion_runs_after_the_plan_and_before_the_config_write() {
    let scratch = Scratch::new();
    let path = scratch.deployment(CONFIG_1_5_5);
    let planned = plan(&Inputs::new(&path, &facts(), &accept)).expect("planned");
    let converted = Cell::new(0);
    {
        let _held = crate::lock::Held::take(&path).unwrap();
        let result = crate::write_attempted(&planned, &[], &accept, None, |_| {
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                CONFIG_1_5_5,
                "the records convert before config.yaml is written"
            );
            converted.set(converted.get() + 1);
            Ok(())
        });
        assert_eq!(result, Ok(Written::Stamped));
    }
    assert_eq!(converted.get(), 1, "the records convert once, in the write");
    assert_eq!(
        read_version(&read_config(&path).unwrap()),
        Ok(CONFIG_FORMAT),
        "config.yaml is stamped after the conversion"
    );

    let scratch = Scratch::new();
    let path = scratch.deployment(CONFIG_1_5_5);
    let planned = plan(&Inputs::new(&path, &facts(), &accept)).expect("planned");
    let _held = crate::lock::Held::take(&path).unwrap();
    let result = crate::write_attempted(&planned, &[], &accept, None, |_| {
        Err(Refusal::Config("record conversion refused".into()))
    });
    assert!(result.is_err(), "a refused conversion refuses the write");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        CONFIG_1_5_5,
        "a refused conversion leaves config.yaml as it was"
    );
}
