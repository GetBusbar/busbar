// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's key moves: the data file parses strictly, each `config` row renames its key in place and
//! refuses an occupied destination, an unlisted key is untouched, and each `record` row renames a
//! 1.5.5 head's column for its kind only, refusing a half-renamed head.

use busbar_contract::yaml::{self, ValueExt};

use super::*;
use crate::scratch::{accept, facts, Scratch};

fn doc(text: &str) -> Value {
    yaml::from_str(text).expect("fixture parses")
}

fn renamed(source: &str, rows: &[KeyMove]) -> Result<(Value, Vec<String>), Refusal> {
    renamed_in(source, rows, &[])
}

/// As [`renamed`], with `sets` the member-set parents the installed planes declare.
fn renamed_in(
    source: &str,
    rows: &[KeyMove],
    sets: &[Vec<String>],
) -> Result<(Value, Vec<String>), Refusal> {
    let mut after = doc(source);
    let mut report = Vec::new();
    run_config(
        after.as_mapping_mut().expect("a mapping"),
        rows,
        sets,
        &mut report,
    )?;
    Ok((after, report))
}

fn keys(value: &Value) -> Vec<String> {
    value
        .as_mapping()
        .expect("a mapping")
        .iter()
        .map(|(key, _)| key.as_str().expect("a text key").to_owned())
        .collect()
}

fn row(surface: Surface, scope: &[&str], old: &str, new: &str) -> KeyMove {
    KeyMove {
        surface,
        scope: scope.iter().map(|s| (*s).to_owned()).collect(),
        old: old.to_owned(),
        new: new.to_owned(),
        note: "n".to_owned(),
    }
}

/// The shipped config rows under `limits` (the member-set row has its own tests below).
fn config_rows() -> Vec<KeyMove> {
    shipped()
        .expect("the shipped data parses")
        .iter()
        .filter(|row| row.surface == Surface::Config && row.scope == ["limits"])
        .cloned()
        .collect()
}

// ---- the data file ----

/// The shipped file parses, and holds the PM's first rows: core's two former connection settings
/// and its two ledger columns.
#[test]
fn the_shipped_key_moves_parse_and_hold_the_ruled_rows() {
    let rows = parse(DATA).expect("formats/1.5.5/key-moves.tsv parses");
    let seen: Vec<(Surface, String, &str, &str)> = rows
        .iter()
        .map(|row| {
            (
                row.surface,
                row.scope_text(),
                row.old.as_str(),
                row.new.as_str(),
            )
        })
        .collect();
    for wanted in [
        (
            Surface::Config,
            "limits",
            "pool_max_idle_per_host",
            "idle_conns_per_host",
        ),
        (
            Surface::Config,
            "limits",
            "pool_idle_timeout_secs",
            "idle_conn_timeout_secs",
        ),
        (
            Surface::Config,
            "@set.on_exhausted",
            "fallback_pool",
            "fallback_set",
        ),
        (Surface::Config, "plugins.fetch.[*]", "github", "release"),
        (Surface::Record, "usage", "model", "lane"),
        (Surface::Record, "metering", "model", "lane"),
    ] {
        assert!(
            seen.contains(&(wanted.0, wanted.1.to_owned(), wanted.2, wanted.3)),
            "{wanted:?} missing from {seen:?}"
        );
    }
    assert_eq!(shipped().expect("parses"), rows.as_slice());
    assert!(rows.iter().all(|row| !row.note.is_empty()));
}

#[test]
fn blank_lines_and_comments_are_skipped() {
    let rows = parse("# head\n\n# more\nconfig\t.\ta\tb\tnote with spaces\n").expect("parses");
    assert_eq!(rows.len(), 1);
    assert!(rows[0].scope.is_empty(), "`.` is the root");
    assert_eq!(rows[0].note, "note with spaces");
}

/// Every malformed row refuses naming its line; none is skipped.
#[test]
fn a_malformed_row_is_refused_naming_its_line() {
    for (text, says) in [
        ("config\tlimits\ta\tb\n", "fields"),
        ("config\tlimits\ta\tb\tn\textra\n", "fields"),
        ("config limits a b n\n", "fields"),
        ("wire\tlimits\ta\tb\tn\n", "unknown surface"),
        ("record\tledger\ta\tb\tn\n", "unknown record kind"),
        ("config\tlimits\t\tb\tn\n", "empty"),
        ("config\tlimits\ta\tb\t\n", "empty"),
        ("config\tlimits\ta\tb\tn\r\n", "whitespace"),
        ("config\tlimits\t a\tb\tn\n", "whitespace"),
        ("config\tlimits..x\ta\tb\tn\n", "dotted path"),
        ("config\tlimits\ta.b\tc\tn\n", "one key"),
        ("config\tlimits\ta\t*\tn\n", "one key"),
        ("config\tlimits\t[*]\tb\tn\n", "one key"),
        ("config\tlimits\ta\ta\tn\n", "same key"),
        ("config\tlimits.@set\ta\tb\tn\n", "first segment"),
        (
            "config\tlimits\ta\tb\tn\nconfig\tlimits\ta\tc\tn\n",
            "listed twice",
        ),
        (
            "config\tlimits\ta\tb\tn\nconfig\tlimits\tc\tb\tn\n",
            "renamed `b`",
        ),
        (
            "config\tlimits\ta\tb\tn\nconfig\tlimits\tb\tc\tn\n",
            "chain",
        ),
        (
            "config\tlimits\ta\tb\tn\nconfig\tlimits\tc\ta\tn\n",
            "chain",
        ),
    ] {
        let refusal = parse(text).expect_err(text);
        assert!(refusal.contains("line "), "{refusal}");
        assert!(refusal.contains(says), "{text:?}: {refusal}");
    }
}

/// The same key in another scope or surface is another row.
#[test]
fn the_same_old_key_in_two_scopes_is_two_rows() {
    let rows = parse(
        "config\tlimits\ta\tb\tn\nconfig\tother\ta\tb\tn\nrecord\tusage\ta\tb\tn\n\
         record\tmetering\ta\tb\tn\n",
    )
    .expect("parses");
    assert_eq!(rows.len(), 4);
}

// ---- config rows ----

/// Each shipped config row renames its key in place: the value as written, the position kept, the
/// other keys untouched, one report line.
#[test]
fn each_config_row_renames_its_key_in_place() {
    for row in config_rows() {
        let source = format!(
            "limits:\n  before: 1\n  {}: 16\n  after: x\nother:\n  {}: 3\n",
            row.old, row.old
        );
        let (after, report) = renamed(&source, std::slice::from_ref(&row)).expect("renamed");
        let limits = after.get("limits").expect("limits kept");
        assert_eq!(
            keys(limits),
            ["before", row.new.as_str(), "after"],
            "{}",
            row.old
        );
        assert_eq!(limits.get(row.new.as_str()), Some(&doc("16")));
        assert_eq!(limits.get("before"), Some(&doc("1")));
        assert_eq!(limits.get("after"), Some(&doc("x")));
        // Unlisted: the same key under another section is not this row's.
        assert_eq!(
            after
                .get("other")
                .and_then(|other| other.get(row.old.as_str())),
            Some(&doc("3"))
        );
        assert_eq!(report.len(), 1, "{report:?}");
        assert!(
            report[0].contains(&format!("limits.{}", row.old))
                && report[0].contains(&format!("limits.{}", row.new)),
            "{report:?}"
        );
    }
}

/// A destination the operator already wrote refuses CONFIG naming both paths, whatever it holds.
#[test]
fn each_config_row_refuses_an_occupied_destination() {
    for row in config_rows() {
        for written in ["7", "~", "{}"] {
            let source = format!("limits:\n  {}: 16\n  {}: {written}\n", row.old, row.new);
            let refusal = renamed(&source, std::slice::from_ref(&row)).expect_err(&source);
            let Refusal::Config(text) = &refusal else {
                panic!("{refusal:?}");
            };
            assert!(
                text.contains(&format!("`limits.{}`", row.new))
                    && text.contains(&format!("`limits.{}`", row.old))
                    && text.contains("nothing was written"),
                "{text}"
            );
        }
    }
}

/// A document without the key, or without the section, is untouched and reports nothing.
#[test]
fn a_document_without_the_old_key_is_untouched() {
    let rows = config_rows();
    for source in [
        "listen: 0.0.0.0:8080\n",
        "limits:\n  idle_conns_per_host: 4\n",
        "limits: 3\n",
        "limits: ~\n",
    ] {
        let (after, report) = renamed(source, &rows).expect("nothing to rename");
        assert_eq!(after, doc(source));
        assert!(report.is_empty(), "{report:?}");
    }
}

/// `*` visits every mapping at its level; a non-mapping value is passed over.
#[test]
fn a_wildcard_scope_renames_under_every_entry() {
    let rows = [row(Surface::Config, &["a", "*", "b"], "old", "new")];
    let (after, report) = renamed(
        "a:\n  x:\n    b: {old: 1, keep: 2}\n  y:\n    b: {old: 3}\n  z: 4\n  w:\n    c: {old: 5}\n",
        &rows,
    )
    .expect("renamed");
    assert_eq!(
        after,
        doc("a:\n  x:\n    b: {new: 1, keep: 2}\n  y:\n    b: {new: 3}\n  z: 4\n  w:\n    c: {old: 5}\n")
    );
    assert_eq!(report.len(), 2, "{report:?}");
}

/// Under a sequence, `[*]` visits each mapping item (its index the report's path segment), block or
/// flow; a scalar item is passed over. Neither `*` nor a named segment enters a sequence, and `[*]`
/// matches no mapping key: a row walks a list only where it says so.
#[test]
fn a_sequence_item_key_moves_under_an_items_scope() {
    let rows = [row(Surface::Config, &["a", "list", "[*]"], "old", "new")];
    let (after, report) = renamed(
        "a:\n  list:\n    - old: 1\n      keep: 2\n    - {old: 3}\n    - 4\n    - {other: 5}\n",
        &rows,
    )
    .expect("renamed");
    assert_eq!(
        after,
        doc(
            "a:\n  list:\n    - new: 1\n      keep: 2\n    - {new: 3}\n    - 4\n    - {other: 5}\n"
        )
    );
    assert_eq!(report.len(), 2, "{report:?}");
    assert!(
        report[0].contains("`a.list.0.old`") && report[0].contains("`a.list.0.new`"),
        "{report:?}"
    );
    assert!(report[1].contains("`a.list.1.new`"), "{report:?}");
    let source = "a:\n  list:\n    - old: 1\n  map:\n    x: {old: 2}\n";
    for scope in [&["a", "list", "0"][..], &["a", "list", "*"], &["a", "[*]"]] {
        let rows = [row(Surface::Config, scope, "old", "new")];
        let (untouched, report) = renamed(source, &rows).expect("nothing to rename");
        assert_eq!(untouched, doc(source), "{scope:?}");
        assert!(report.is_empty(), "{scope:?}: {report:?}");
    }
}

/// The shipped plugins.fetch row: each entry's 1.5.5 release-ref key is renamed `release`, its
/// value as written; an entry writing both refuses CONFIG naming both paths.
#[test]
fn the_fetch_entry_release_key_moves_and_refuses_both_spellings() {
    let row = shipped()
        .expect("the shipped data parses")
        .iter()
        .find(|row| row.scope == ["plugins", "fetch", "[*]"])
        .cloned()
        .expect("the plugins.fetch row is shipped");
    let (after, report) = renamed(
        "plugins:\n  fetch:\n    - github: acme/widget@v2.0.1\n      sha256: deadbeef\n    \
         - url: https://host/p.tar.gz\n",
        std::slice::from_ref(&row),
    )
    .expect("renamed");
    assert_eq!(
        after,
        doc(
            "plugins:\n  fetch:\n    - release: acme/widget@v2.0.1\n      sha256: deadbeef\n    \
             - url: https://host/p.tar.gz\n"
        )
    );
    assert_eq!(report.len(), 1, "{report:?}");
    let refusal = renamed(
        "plugins:\n  fetch:\n    - {github: acme/a@v1, release: acme/a@v1}\n",
        std::slice::from_ref(&row),
    )
    .expect_err("both spellings");
    let Refusal::Config(text) = &refusal else {
        panic!("{refusal:?}");
    };
    assert!(
        text.contains("`plugins.fetch.0.release`") && text.contains("`plugins.fetch.0.github`"),
        "{text}"
    );
}

/// The shipped member-set row.
fn fallback_row() -> KeyMove {
    shipped()
        .expect("the shipped data parses")
        .iter()
        .find(|row| row.scope.first().map(String::as_str) == Some(MEMBER_SETS))
        .cloned()
        .expect("the member-set fallback row is shipped")
}

/// A `@set` row renames under every member set a plane declares (an entry writing `members` at a
/// declared set parent), in place, and nowhere else: not outside the declared parents, not in an
/// entry of the parent that is no set, and not with no declared set at all.
#[test]
fn a_member_set_row_renames_in_each_declared_set_only() {
    let row = fallback_row();
    let source = "\
plane:
  hot:
    members: [a, b]
    on_exhausted: { fallback_pool: cold }
  cold:
    members: [c]
    on_exhausted: least_bad
  catalog:
    on_exhausted: { fallback_pool: hot }
elsewhere:
  hot:
    members: [a]
    on_exhausted: { fallback_pool: cold }
";
    let sets = [vec!["plane".to_owned()]];
    let (after, report) = renamed_in(source, std::slice::from_ref(&row), &sets).expect("renamed");
    assert_eq!(
        after,
        doc("\
plane:
  hot:
    members: [a, b]
    on_exhausted: { fallback_set: cold }
  cold:
    members: [c]
    on_exhausted: least_bad
  catalog:
    on_exhausted: { fallback_pool: hot }
elsewhere:
  hot:
    members: [a]
    on_exhausted: { fallback_pool: cold }
")
    );
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(
        report[0].contains("plane.hot.on_exhausted.fallback_pool")
            && report[0].contains("plane.hot.on_exhausted.fallback_set"),
        "{report:?}"
    );
    let (untouched, report) =
        renamed_in(source, std::slice::from_ref(&row), &[]).expect("nothing declared");
    assert_eq!(untouched, doc(source));
    assert!(report.is_empty(), "{report:?}");
}

/// A set that already writes the 1.6.0 key beside the 1.5.5 one refuses CONFIG naming both.
#[test]
fn a_member_set_row_refuses_an_occupied_destination() {
    let row = fallback_row();
    let source = "plane:\n  hot:\n    members: [a]\n    on_exhausted: { fallback_pool: x, fallback_set: y }\n";
    let refusal = renamed_in(
        source,
        std::slice::from_ref(&row),
        &[vec!["plane".to_owned()]],
    )
    .expect_err("both spellings");
    let Refusal::Config(text) = &refusal else {
        panic!("{refusal:?}");
    };
    assert!(
        text.contains("`plane.hot.on_exhausted.fallback_set`")
            && text.contains("`plane.hot.on_exhausted.fallback_pool`"),
        "{text}"
    );
}

/// A root row renames a top-level key.
#[test]
fn a_root_scope_renames_a_top_level_key() {
    let rows = parse("config\t.\told_root\tnew_root\tn\n").expect("parses");
    let (after, _) = renamed("first: 1\nold_root: {a: 1}\nlast: 2\n", &rows).expect("renamed");
    assert_eq!(keys(&after), ["first", "new_root", "last"]);
}

/// `record` rows never touch config.yaml.
#[test]
fn record_rows_do_not_touch_the_config() {
    let rows = [row(Surface::Record, &["usage"], "limits", "renamed")];
    let source = "limits:\n  a: 1\n";
    let (after, report) = renamed(source, &rows).expect("nothing");
    assert_eq!(after, doc(source));
    assert!(report.is_empty());
}

/// Through the whole 1.5.5 -> 1 step: the operator's text keeps its comments, its order and its
/// values; only the two keys' spellings change.
#[test]
fn the_upgrade_renames_core_connection_keys_keeping_the_text() {
    let source = "\
listen: 0.0.0.0:8080
store:
  module: sqlite
limits:
  # connections
  pool_max_idle_per_host: 16   # per host
  # and how long
  pool_idle_timeout_secs: 90   # seconds
";
    let scratch = Scratch::new();
    let path = scratch.deployment(source);
    let plan = crate::plan(&crate::Inputs::new(&path, &facts(), &accept)).expect("planned");
    let text = plan.planned();
    assert!(
        text.contains(
            "  # connections\n  idle_conns_per_host: 16   # per host\n  # and how long\n  \
             idle_conn_timeout_secs: 90   # seconds\n"
        ),
        "{text}"
    );
    assert!(
        !text.contains("pool_max_idle_per_host") && !text.contains("pool_idle_timeout_secs"),
        "{text}"
    );
    let report = plan.report();
    assert!(
        report
            .iter()
            .any(|line| line.contains("`limits.pool_max_idle_per_host` renamed")),
        "{report:?}"
    );
}

/// Through the whole 1.5.5 -> 1 step: each plugins.fetch entry's release-ref key is respelled in
/// the operator's text, block item and flow item alike, comments and values kept.
#[test]
fn the_upgrade_renames_the_fetch_release_key_keeping_the_text() {
    let source = "\
listen: 0.0.0.0:8080
store:
  module: sqlite
plugins:
  dir: plugins
  fetch:
    # the widget pack
    - github: acme/widget@v2.0.1   # pinned
      sha256: deadbeef
    - { github: acme/other@v1.0.0 }
    - url: https://host/p.tar.gz
";
    let scratch = Scratch::new();
    let path = scratch.deployment(source);
    let plan = crate::plan(&crate::Inputs::new(&path, &facts(), &accept)).expect("planned");
    let text = plan.planned();
    assert!(
        text.contains(
            "    # the widget pack\n    - release: acme/widget@v2.0.1   # pinned\n      sha256: deadbeef\n"
        ),
        "{text}"
    );
    assert!(text.contains("release: acme/other@v1.0.0"), "{text}");
    assert!(
        text.contains("    - url: https://host/p.tar.gz\n"),
        "{text}"
    );
    assert!(!text.contains("github"), "{text}");
    let report = plan.report();
    assert!(
        report
            .iter()
            .any(|line| line.contains("`plugins.fetch.0.github` renamed")),
        "{report:?}"
    );
}

/// The upgrade refuses, writing nothing, when the operator wrote both spellings.
#[test]
fn the_upgrade_refuses_both_spellings_of_one_key() {
    let source = "\
listen: 0.0.0.0:8080
store:
  module: sqlite
limits:
  pool_max_idle_per_host: 16
  idle_conns_per_host: 8
";
    let scratch = Scratch::new();
    let path = scratch.deployment(source);
    let refusal = crate::plan(&crate::Inputs::new(&path, &facts(), &accept)).expect_err("refused");
    assert_eq!(refusal.word(), "CONFIG", "{refusal:?}");
    assert_eq!(
        std::fs::read_to_string(&path).expect("config kept"),
        source,
        "nothing was written"
    );
}

// ---- record rows ----

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

/// A head of the row's kind reads the old column under its new name, in place; every other column,
/// and every head of another kind, is untouched.
#[test]
fn a_record_row_renames_its_kinds_column_only() {
    let rows = shipped().expect("parses");
    let mut usage = names(&["window_start", "bucket_id", "model", "requests"]);
    rename_columns("usage", &mut usage, rows).expect("renamed");
    assert_eq!(
        usage,
        names(&["window_start", "bucket_id", "lane", "requests"])
    );

    let mut metering = names(&["bucket", "key_id", "provider", "model", "tokens_input"]);
    rename_columns("metering", &mut metering, rows).expect("renamed");
    assert_eq!(
        metering,
        names(&["bucket", "key_id", "provider", "lane", "tokens_input"])
    );

    let mut key = names(&["id", "name", "model"]);
    rename_columns("key", &mut key, rows).expect("nothing for the key kind");
    assert_eq!(
        key,
        names(&["id", "name", "model"]),
        "a kind without the row"
    );

    let mut already = names(&["window_start", "lane"]);
    rename_columns("usage", &mut already, rows).expect("already 1.6.0");
    assert_eq!(already, names(&["window_start", "lane"]));
}

#[test]
fn a_head_naming_both_spellings_is_refused() {
    let rows = shipped().expect("parses");
    let mut both = names(&["window_start", "model", "lane"]);
    let text = rename_columns("usage", &mut both, rows).expect_err("half-renamed");
    assert!(
        text.contains("`model`") && text.contains("`lane`"),
        "{text}"
    );
    assert!(text.contains("half-renamed"), "{text}");
}

/// The record kinds a row may name are the roles a head states, one word each.
#[test]
fn every_record_row_names_a_head_role() {
    for row in shipped()
        .expect("parses")
        .iter()
        .filter(|row| row.surface == Surface::Record)
    {
        assert_eq!(row.scope.len(), 1, "{row:?}");
        assert!(RECORD_SCOPES.contains(&row.scope[0].as_str()), "{row:?}");
    }
}

/// A stored 1.5.5 usage row and metering row carry `model`: the record step's rename reads the
/// head as `lane`, no `model` is left, and the cell at that position (the lane the row counts) is
/// untouched, so the row reads back with the same value under the new name.
#[test]
fn a_1_5_5_usage_and_metering_row_read_back_with_the_same_lane_value() {
    let rows = shipped().expect("parses");
    let cases: [(&str, &[&str], &[&str]); 2] = [
        (
            "usage",
            &["window_start", "bucket_id", "model", "requests"],
            &["1700000040", "vk_team", "claude", "7"],
        ),
        (
            "metering",
            &["bucket", "key_id", "provider", "model", "tokens_input"],
            &["19675", "vk_team", "anthropic", "gpt-4o", "800"],
        ),
    ];
    for (kind, head, cells) in cases {
        let at = head.iter().position(|name| *name == "model").expect("old");
        let mut renamed = names(head);
        rename_columns(kind, &mut renamed, rows).expect("renamed");
        assert!(!renamed.iter().any(|name| name == "model"), "{kind}");
        assert_eq!(renamed[at], "lane", "{kind}: the same position");
        assert_eq!(cells[at], if kind == "usage" { "claude" } else { "gpt-4o" });
        for (i, name) in head.iter().enumerate().filter(|(i, _)| *i != at) {
            assert_eq!(renamed[i], *name, "{kind}: every other column untouched");
        }
    }
}
