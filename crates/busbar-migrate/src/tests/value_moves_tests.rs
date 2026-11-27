// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's value moves: the data file parses strictly, a listed value is rewritten in place in a list
//! or a scalar, a value already new or unlisted is untouched, a removed value is dropped with a note,
//! and a 1.5.5 config naming the old signals, streams, fields and styles upgrades to the new names
//! with its comments kept, then upgrades again as a no-op.

use busbar_contract::yaml::{self, ValueExt};

use super::*;
use crate::patch;

fn row(path: &str, old: &str, new: Option<&str>) -> ValueMove {
    ValueMove {
        path: path.split('.').map(str::to_owned).collect(),
        old: old.to_owned(),
        new: new.map(str::to_owned),
        note: "n".to_owned(),
    }
}

/// Run `rows` over the document `source`, as the upgrade step does.
fn moved(source: &str, rows: &[ValueMove]) -> (yaml::Value, Vec<String>) {
    let mut after: yaml::Value = yaml::from_str(source).expect("fixture parses");
    let mut report = Vec::new();
    run(
        after.as_mapping_mut().expect("a mapping"),
        rows,
        &mut report,
    );
    (after, report)
}

// ---- the data file ----

#[test]
fn the_shipped_value_moves_parse_and_hold_the_ruled_rows() {
    let rows = parse(DATA).expect("formats/1.5.5/value-moves.tsv parses");
    assert_eq!(shipped().expect("parses"), rows.as_slice());
    assert!(rows.iter().all(|row| !row.note.is_empty()));
    let seen: Vec<(String, &str, Option<&str>)> = rows
        .iter()
        .map(|row| (row.path_text(), row.old.as_str(), row.new.as_deref()))
        .collect();
    for (path, old, new) in [
        (
            "hooks.*.signals",
            "response_tokens_out",
            Some("response_units_out"),
        ),
        ("hooks.*.signals", "request_tool_count", None),
        ("export.*.streams", "decisions", Some("routing")),
        ("export.*.fields", "tokens_in", None),
        ("export.*.fields", "provider", None),
        ("export.*.fields", "finish_reason", None),
        ("export.*.fields", "model", Some("member")),
        (
            "auth.*.style",
            "oauth-token-exchange",
            Some("token-exchange"),
        ),
        (
            "auth.*.style",
            "oauth-connection",
            Some("caller-connection"),
        ),
    ] {
        assert!(
            seen.contains(&(path.to_owned(), old, new)),
            "{path} {old} missing from {seen:?}"
        );
    }
}

#[test]
fn blank_lines_and_comments_are_skipped_and_a_dash_drops() {
    let rows = parse("# head\n\nconfig\ta.*.b\tx\t-\tgone for good\n").expect("parses");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].new, None);
    assert_eq!(rows[0].note, "gone for good");
}

#[test]
fn a_malformed_row_is_refused_naming_its_line() {
    for (text, says) in [
        ("config\ta.b\tx\ty\n", "fields"),
        ("config\ta.b\tx\ty\tn\textra\n", "fields"),
        ("record\ta.b\tx\ty\tn\n", "unknown surface"),
        ("config\ta.b\t\ty\tn\n", "empty"),
        ("config\ta.b\tx\ty\tn\r\n", "whitespace"),
        ("config\ta..b\tx\ty\tn\n", "dotted path"),
        ("config\ta.b\tx.z\ty\tn\n", "one word"),
        ("config\ta.b\t-\ty\tn\n", "one word"),
        ("config\ta.b\tx\t*\tn\n", "one word"),
        ("config\ta.b\tx\tx\tn\n", "same word"),
        (
            "config\ta.b\tx\ty\tn\nconfig\ta.b\tx\tz\tn\n",
            "listed twice",
        ),
        (
            "config\ta.b\tx\ty\tn\nconfig\ta.b\tz\ty\tn\n",
            "renamed `y`",
        ),
        ("config\ta.b\tx\ty\tn\nconfig\ta.b\ty\tz\tn\n", "chain"),
        ("config\ta.b\tx\ty\tn\nconfig\ta.b\tz\tx\tn\n", "chain"),
    ] {
        let error = parse(text).expect_err(text);
        assert!(
            error.contains("line 1") || error.contains("line 2"),
            "{error}"
        );
        assert!(error.contains(says), "{text:?}: {error}");
    }
    // The same word on another path is not a clash.
    parse("config\ta.b\tx\ty\tn\nconfig\ta.c\tx\ty\tn\nconfig\ta.c\tz\t-\tn\n").expect("parses");
}

// ---- the rewrite ----

#[test]
fn a_listed_list_element_is_renamed_in_place_and_the_rest_is_kept() {
    let rows = [row(
        "hooks.*.signals",
        "response_tokens_out",
        Some("response_units_out"),
    )];
    let (after, report) = moved(
        "hooks:\n  a: {signals: [x, response_tokens_out, y]}\n  b: {signals: [response_tokens_out]}\n  c: {signals: [z]}\n",
        &rows,
    );
    let signals = |name: &str| {
        after
            .at("hooks")
            .at(name)
            .at("signals")
            .as_sequence()
            .expect("a list")
            .iter()
            .map(|v| v.as_str().expect("text").to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(signals("a"), ["x", "response_units_out", "y"]);
    assert_eq!(signals("b"), ["response_units_out"]);
    assert_eq!(signals("c"), ["z"]);
    assert_eq!(report.len(), 2);
    assert!(report[0].contains("hooks.a.signals"), "{report:?}");
}

#[test]
fn a_value_already_new_is_left_and_an_old_beside_it_is_not_duplicated() {
    let rows = [row("p.*.l", "old", Some("new"))];
    let (after, report) = moved("p:\n  a: {l: [new, other]}\n  b: {l: [old, new]}\n", &rows);
    assert_eq!(
        after
            .at("p")
            .at("a")
            .at("l")
            .as_sequence()
            .expect("list")
            .len(),
        2
    );
    assert_eq!(
        after
            .at("p")
            .at("b")
            .at("l")
            .as_sequence()
            .expect("list")
            .len(),
        1
    );
    assert_eq!(report.len(), 1, "{report:?}");
    assert!(report[0].contains("already listed"), "{report:?}");
}

#[test]
fn a_removed_value_is_dropped_with_a_note_in_a_list_and_a_scalar() {
    let rows = [row("p.*.l", "gone", None), row("p.*.s", "gone", None)];
    let (after, report) = moved("p:\n  a: {l: [keep, gone], s: gone, t: gone}\n", &rows);
    assert_eq!(
        after
            .at("p")
            .at("a")
            .at("l")
            .as_sequence()
            .expect("list")
            .len(),
        1
    );
    assert!(after.at("p").at("a").get("s").is_none());
    assert!(
        after.at("p").at("a").get("t").is_some(),
        "another key is untouched"
    );
    assert_eq!(report.len(), 2);
    assert!(
        report.iter().all(|line| line.contains("removed (n)")),
        "{report:?}"
    );
}

#[test]
fn a_scalar_is_rewritten_and_a_non_matching_shape_is_untouched() {
    let rows = [row(
        "auth.*.style",
        "oauth-connection",
        Some("caller-connection"),
    )];
    let (after, report) = moved(
        "auth:\n  chain: [keys]\n  a-outbound: {style: oauth-connection}\n  b-outbound: {style: bearer}\n  c: {style: [oauth-connection]}\n",
        &rows,
    );
    assert_eq!(
        after.at("auth").at("a-outbound").at("style").as_str(),
        Some("caller-connection")
    );
    assert_eq!(
        after.at("auth").at("b-outbound").at("style").as_str(),
        Some("bearer")
    );
    assert_eq!(
        report.len(),
        2,
        "the list at c is read as a list: {report:?}"
    );
}

#[test]
fn lookup_names_a_rename_a_removal_and_an_unlisted_word() {
    let rows = shipped().expect("parses");
    let path = "hooks.*.signals";
    assert_eq!(
        lookup(rows, path, "response_tokens_out"),
        Moved::To("response_units_out")
    );
    assert!(matches!(
        lookup(rows, path, "request_tool_count"),
        Moved::Dropped(_)
    ));
    assert_eq!(lookup(rows, path, "response_units_out"), Moved::Same);
    assert_eq!(
        lookup(rows, "export.*.fields", "response_tokens_out"),
        Moved::Same
    );
}

// ---- a 1.5.5 config, upgraded ----

const CONFIG_1_5_5: &str = "\
# my gateway
hooks:
  audit:
    module: audit-tap
    kind: tap
    signals: [requested_model, response_tokens_out, request_tool_count, latency_ms]   # what it reads
export:
  logs:
    module: request-log-file
    streams: [decisions, prompts, completions]   # all three
    fields: [pool, model_requested, model_served, model, tokens_in, tokens_out, messages, finish_reason, cost]
auth:
  chain: [keys]
  a-outbound: {style: oauth-token-exchange, credential: c}   # exchange
  b-outbound: {style: oauth-connection, credential: d}
  c-outbound: {style: bearer, credential: e}
";

const CONFIG_1_6_0: &str = "\
# my gateway
hooks:
  audit:
    module: audit-tap
    kind: tap
    signals: [requested_member, response_units_out, latency_ms]   # what it reads
export:
  logs:
    module: request-log-file
    streams: [routing, request_content, response_content]   # all three
    fields: [member_set, member_requested, member_served, member, cost]
auth:
  chain: [keys]
  a-outbound: {style: token-exchange, credential: c}   # exchange
  b-outbound: {style: caller-connection, credential: d}
  c-outbound: {style: bearer, credential: e}
";

/// One upgrade of `text`: the step's tree edit, written back through the patch writer.
fn upgrade(text: &str) -> (String, Vec<String>) {
    let before = patch::document(text).expect("parses");
    let mut after = before.clone();
    let mut report = Vec::new();
    run_shipped(after.as_mapping_mut().expect("a mapping"), &mut report).expect("shipped rows");
    (
        patch::rewrite(text, &before, &after, "config.yaml").expect("writes"),
        report,
    )
}

#[test]
fn a_1_5_5_config_upgrades_to_the_new_names_with_its_comments_and_a_second_run_is_a_no_op() {
    let (once, report) = upgrade(CONFIG_1_5_5);
    assert_eq!(once, CONFIG_1_6_0);
    assert!(
        report
            .iter()
            .any(|line| line.contains("request_tool_count") && line.contains("removed")),
        "{report:?}"
    );
    assert_eq!(report.len(), 16, "{report:?}");
    let (twice, again) = upgrade(&once);
    assert_eq!(twice, once);
    assert!(again.is_empty(), "{again:?}");
}

#[test]
fn the_removed_signal_names_each_hook_that_subscribed_and_says_the_operator_must_act() {
    let text = "\
hooks:
  audit: {kind: tap, signals: [request_tool_count, latency_ms]}
  budget: {kind: tap, signals: [requested_model, request_tool_count]}
  quiet: {kind: tap, signals: [latency_ms]}
";
    let (once, report) = upgrade(text);
    for hook in ["audit", "budget"] {
        let line = report
            .iter()
            .find(|line| {
                line.contains(&format!("hooks.{hook}.signals"))
                    && line.contains("request_tool_count")
            })
            .unwrap_or_else(|| panic!("a line for hook {hook}: {report:?}"));
        assert!(line.contains("removed"), "{line}");
        assert!(line.contains("policy input is GONE"), "{line}");
        assert!(line.contains("operator must act"), "{line}");
    }
    assert!(
        !report.iter().any(|line| line.contains("hooks.quiet")),
        "{report:?}"
    );
    assert!(!once.contains("request_tool_count"), "{once}");
}

#[test]
fn an_unmigrated_1_6_0_document_with_an_old_word_is_listed_naming_the_new_word() {
    let rows = shipped().expect("parses");
    let doc: yaml::Value = yaml::from_str(
        "\
hooks:
  a: {signals: [requested_model, request_tool_count, latency_ms]}
export:
  logs: {streams: [decisions], fields: [tokens_in, cost]}
auth:
  x: {style: oauth-token-exchange}
  y: {style: bearer}
",
    )
    .expect("parses");
    let hits = stale_words(doc.as_mapping().expect("a mapping"), rows);
    let has = |at: &str, old: &str, new: &str| {
        hits.iter()
            .any(|h| h.contains(at) && h.contains(old) && h.contains(new))
    };
    assert!(
        has("hooks.a.signals", "requested_model", "requested_member"),
        "{hits:?}"
    );
    assert!(
        has("hooks.a.signals", "request_tool_count", "Remove it"),
        "{hits:?}"
    );
    assert!(
        has("export.logs.streams", "decisions", "routing"),
        "{hits:?}"
    );
    assert!(
        has("export.logs.fields", "tokens_in", "Remove it"),
        "{hits:?}"
    );
    assert!(
        has("auth.x.style", "oauth-token-exchange", "token-exchange"),
        "{hits:?}"
    );
    assert_eq!(hits.len(), 5, "{hits:?}");

    let migrated: yaml::Value = yaml::from_str(CONFIG_1_6_0).expect("parses");
    assert!(stale_words(migrated.as_mapping().expect("a mapping"), rows).is_empty());
}
