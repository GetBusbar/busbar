// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The parser options that are security decisions, one named test each (YAML-3.0-MOVE ruling 4).
//!
//! `busbar_contract::yaml::options()` is the one call site that sets them, and it writes every one
//! out instead of taking the crate's default, so an upgrade of serde-saphyr cannot change one
//! without this file going red. Each test pins the option's value at that call site and, where an
//! input can show it in a test's time and memory, the reading it gives. A limit that another limit
//! always reaches first (`max_events` behind `max_nodes`, `flow_nesting_limit` behind
//! `max_depth`) or that no busbar read can reach (reader input, includes) is pinned by value, and
//! the test says which limit binds instead.
//!
//! The refusals are checked by [`yaml::Error::category`], never by the parser's wording.

use std::collections::BTreeMap;

use busbar_contract::yaml::{self, prelude::*};
use serde::Deserialize;

fn tree(text: &str) -> Value {
    yaml::from_str::<Value>(text).unwrap_or_else(|e| panic!("{text:?}: {e}"))
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn refusal(text: &str) -> yaml::Error {
    match yaml::from_str::<Value>(text) {
        Ok(read) => panic!("{:?} was read ({read:?}); it must be refused", clip(text)),
        Err(e) => e,
    }
}

fn clip(text: &str) -> String {
    text.chars().take(80).collect()
}

// ---- Duplicate keys ----

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct Named {
    name: String,
}

/// Duplicate keys: every repeat reaches the reader (`DuplicateKeyPolicy::PassThrough`), and the
/// reader decides as 1.5.5's did: an untyped read refuses it at the repeat, a struct refuses it
/// (serde's `duplicate field`), a typed map keeps the last value.
#[test]
fn security_duplicate_keys_reach_the_reader_which_refuses_them() {
    assert!(matches!(
        yaml::options().duplicate_keys,
        serde_saphyr::DuplicateKeyPolicy::PassThrough
    ));
    let error = refusal("a: 1\nb: 2\na: 3\n");
    assert_eq!(error.category(), "duplicate-key", "{error}");
    let at = error.location().expect("the repeat is placed");
    assert_eq!((at.line(), at.column()), (3, 1), "{error}");

    let error = yaml::from_str::<Named>("name: x\nname: y\n").expect_err("a struct refuses it");
    assert!(
        error.message().starts_with("duplicate field `name`"),
        "{error}"
    );

    let map: BTreeMap<String, u32> = yaml::from_str("k: 1\nk: 2\n").expect("a map keeps the last");
    assert_eq!(map, BTreeMap::from([("k".to_owned(), 2)]));
}

// ---- Merge keys ----

/// Merge keys: `<<` is an ordinary key (`MergeKeyPolicy::AsOrdinary`), so no mapping takes keys
/// from an anchor it does not spell out.
#[test]
fn security_merge_keys_are_never_expanded() {
    assert!(matches!(
        yaml::options().merge_keys,
        serde_saphyr::MergeKeyPolicy::AsOrdinary
    ));
    let doc = tree("base: &b\n  admin: true\nuser:\n  <<: *b\n  name: x\n");
    let user = doc.at("user");
    assert!(user.get("<<").is_some(), "{doc:?}");
    assert!(user.get("admin").is_none(), "{doc:?}");
}

// ---- Byte order mark inside a document ----

/// A byte order mark after the first character is content, as libyaml read it
/// (`bom_inside_document_as_content`); a leading one is not.
#[test]
fn security_a_byte_order_mark_inside_a_document_is_content() {
    assert!(yaml::options().bom_inside_document_as_content);
    assert_eq!(tree("k: \u{feff}x\n").at("k"), &text("\u{feff}x"));
    assert_eq!(tree("\u{feff}k: v\n").at("k"), &text("v"));
}

// ---- Implicit typing ----

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct Flag {
    flag: bool,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct Port {
    port: u32,
}

/// `yes`, `no`, `on`, `off`, `y`, `n` are strings and a `bool` field refuses them
/// (`strict_booleans`); only `true` and `false` are booleans.
#[test]
fn security_yes_no_on_off_are_strings_not_booleans() {
    assert!(yaml::options().strict_booleans);
    for word in ["yes", "no", "on", "off", "y", "n", "Yes", "OFF"] {
        assert_eq!(tree(&format!("k: {word}\n")).at("k"), &text(word));
        assert!(yaml::from_str::<Flag>(&format!("flag: {word}\n")).is_err());
    }
    assert_eq!(tree("k: true\n").at("k"), &Value::Bool(true));
}

/// `0644` is a string, never octal (`leading_zero_numbers_as_strings`,
/// `legacy_octal_numbers: false`), and an integer field refuses it.
#[test]
fn security_leading_zero_numbers_are_strings_never_octal() {
    let options = yaml::options();
    assert!(options.leading_zero_numbers_as_strings);
    assert!(!options.legacy_octal_numbers);
    assert_eq!(tree("mode: 0644\n").at("mode"), &text("0644"));
    assert!(yaml::from_str::<Port>("port: 0644\n").is_err());
}

/// `1_000` is a string when read untyped and an integer field refuses it
/// (`allow_numeric_underscores: false`).
#[test]
fn security_underscored_numbers_are_strings() {
    assert!(!yaml::options().allow_numeric_underscores);
    assert_eq!(tree("n: 1_000\n").at("n"), &text("1_000"));
    assert!(yaml::from_str::<Port>("port: 1_000\n").is_err());
}

/// `0XFF` is a string and an integer field refuses it; `0xFF` is the integer 255
/// (`lowercase_radix_prefixes_only`).
#[test]
fn security_uppercase_radix_prefixes_are_strings() {
    assert!(yaml::options().lowercase_radix_prefixes_only);
    assert_eq!(tree("n: 0XFF\n").at("n"), &text("0XFF"));
    assert!(yaml::from_str::<Port>("port: 0XFF\n").is_err());
    assert_eq!(tree("n: 0xFF\n").at("n").as_u64(), Some(255));
}

/// A quoted scalar is a string: an integer or boolean field refuses `'7'` and `"true"`
/// (serde-saphyr 3.0's own rule; no option).
#[test]
fn security_quoted_scalars_are_never_numbers_or_booleans() {
    assert!(yaml::from_str::<Port>("port: '7'\n").is_err());
    assert!(yaml::from_str::<Flag>("flag: \"true\"\n").is_err());
    assert_eq!(tree("k: '7'\n").at("k"), &text("7"));
}

/// An application tag is accepted and kept (`reject_unsupported_tags: false`), as 1.5.5 kept it.
#[test]
fn security_application_tags_are_accepted_and_kept() {
    assert!(!yaml::options().reject_unsupported_tags);
    let doc = tree("k: !Custom v\n");
    assert_eq!(yaml::tag_of(doc.at("k")).as_deref(), Some("!Custom"));
}

/// A refusal never quotes the source text around it (`with_snippet: false`): the text read may
/// hold an interpolated secret.
#[test]
fn security_refusals_never_quote_the_source() {
    assert!(!yaml::options().with_snippet);
    let error = refusal("token: hunter2-not-a-real-secret\nlist: [1, 2\n");
    assert!(
        !error.to_string().contains("hunter2-not-a-real-secret"),
        "{error}"
    );
}

// ---- Depth and size limits ----

/// Sequences and mappings nest 128 deep, as serde_yaml allowed; the 129th is refused on the
/// depth budget.
#[test]
fn security_nesting_is_limited_to_128() {
    assert_eq!(yaml::budget().max_depth, 128);
    assert_eq!(yaml::MAX_DEPTH, 128);
    let nested = |depth: usize| "[".repeat(depth) + &"]".repeat(depth);
    assert!(yaml::from_str::<Value>(&nested(128)).is_ok());
    let error = refusal(&nested(129));
    assert_eq!(error.category(), "budget", "{error}");
}

/// Flow collections nest at most 255 deep; `max_depth` (128) always binds first.
#[test]
fn security_flow_nesting_limit_is_255_behind_the_depth_limit() {
    let budget = yaml::budget();
    assert_eq!(budget.flow_nesting_limit, 255);
    assert!(budget.max_depth < budget.flow_nesting_limit);
}

/// A document holds at most 250,000 nodes.
#[test]
fn security_node_count_is_limited_to_250_000() {
    assert_eq!(yaml::budget().max_nodes, 250_000);
    let sequence = |n: usize| format!("[{}0]\n", "0,".repeat(n - 1));
    assert!(yaml::from_str::<Value>(&sequence(1_000)).is_ok());
    let error = refusal(&sequence(250_010));
    assert_eq!(error.category(), "budget", "{error}");
}

/// At most 1,000,000 parser events; every node is an event, so `max_nodes` binds first.
#[test]
fn security_event_count_is_limited_to_1_000_000_behind_the_node_limit() {
    let budget = yaml::budget();
    assert_eq!(budget.max_events, 1_000_000);
    assert!(budget.max_nodes < budget.max_events);
}

/// At most 64 MiB of scalar text in one read (pinned by value: a test input that size costs more
/// than it shows).
#[test]
fn security_scalar_bytes_are_limited_to_64_mib() {
    assert_eq!(yaml::budget().max_total_scalar_bytes, 64 * 1024 * 1024);
}

/// Reader input is capped at 256 MiB. busbar reads text it already holds (`with_deserializer`
/// over a `&str`), where `max_total_scalar_bytes` and `max_nodes` bind; the reader cap is pinned
/// so a reader-based read can never be unbounded.
#[test]
fn security_reader_input_is_limited_to_256_mib() {
    assert_eq!(
        yaml::budget().max_reader_input_bytes,
        Some(256 * 1024 * 1024)
    );
}

/// A simple key is scanned at most 1,024 characters ahead, YAML's own simple-key limit.
#[test]
fn security_simple_key_lookahead_is_1024() {
    assert_eq!(yaml::budget().simple_key_max_lookahead, 1_024);
}

/// At most 1,024 documents in a stream; busbar's readers take one, and refuse a second.
#[test]
fn security_document_count_is_limited_and_a_second_document_is_refused() {
    assert_eq!(yaml::budget().max_documents, 1_024);
    assert!(yaml::from_str::<Value>("a: 1\n---\nb: 2\n").is_err());
}

/// No `!include` is ever resolved: busbar builds serde-saphyr without its `include` feature and
/// sets no resolver. The nesting cap is pinned at 24 all the same.
#[test]
fn security_include_depth_is_pinned() {
    assert_eq!(yaml::budget().max_inclusion_depth, 24);
}

/// At most 10,000 merge keys; merges are never expanded (`merge_keys: AsOrdinary`), so this is
/// a cap on a feature busbar does not use.
#[test]
fn security_merge_key_count_is_pinned() {
    assert_eq!(yaml::budget().max_merge_keys, 10_000);
}

// ---- Alias and anchor expansion limits ----

/// At most 50,000 distinct anchors.
#[test]
fn security_anchor_count_is_limited_to_50_000() {
    assert_eq!(yaml::budget().max_anchors, 50_000);
    let mut doc = String::new();
    for n in 0..50_010 {
        doc.push_str(&format!("- &a{n} x\n"));
    }
    let error = refusal(&doc);
    assert_eq!(error.category(), "budget", "{error}");
}

/// At most 50,000 alias events. The alias/anchor ratio (below) binds first unless a document
/// defines at least one anchor per ten aliases.
#[test]
fn security_alias_count_is_limited_to_50_000() {
    assert_eq!(yaml::budget().max_aliases, 50_000);
}

/// The alias/anchor ratio heuristic is on: from 100 aliases, more than ten per anchor refuses
/// the document. 50 aliases of one anchor read; 101 are refused.
#[test]
fn security_alias_to_anchor_ratio_is_enforced() {
    let budget = yaml::budget();
    assert!(budget.enforce_alias_anchor_ratio);
    assert_eq!(budget.alias_anchor_min_aliases, 100);
    assert_eq!(budget.alias_anchor_ratio_multiplier, 10);
    let aliases = |n: usize| format!("a: &a x\nb: [{}*a]\n", "*a, ".repeat(n - 1));
    assert!(yaml::from_str::<Value>(&aliases(50)).is_ok());
    let error = refusal(&aliases(101));
    assert_eq!(error.category(), "budget", "{error}");
}

/// Anchored content is recorded for replay at most 1,000,000 events and 64 MiB.
#[test]
fn security_anchor_recording_is_limited() {
    let budget = yaml::budget();
    assert_eq!(budget.max_recorded_anchor_events, 1_000_000);
    assert_eq!(budget.max_recorded_anchor_bytes, 64 * 1024 * 1024);
}

/// Alias replay: at most 1,000,000 replayed events in one read, and replays nest at most 64 deep;
/// one anchor may be expanded any number of times within those. An exponential alias bomb is
/// refused on them, wherever in the document it sits.
#[test]
fn security_alias_replay_is_limited() {
    let limits = yaml::alias_limits();
    assert_eq!(limits.max_total_replayed_events, 1_000_000);
    assert_eq!(limits.max_replay_stack_depth, 64);
    assert_eq!(limits.max_alias_expansions_per_anchor, usize::MAX);
    let options = yaml::options();
    assert_eq!(
        options.alias_limits.max_total_replayed_events,
        limits.max_total_replayed_events
    );
    let mut doc = String::from("a: &a [x, x, x, x, x, x, x, x, x]\n");
    for (name, previous) in ('b'..='z').zip('a'..='y') {
        let row = vec![format!("*{previous}"); 9].join(", ");
        doc.push_str(&format!("{name}: &{name} [{row}]\n"));
    }
    let error = refusal(&doc);
    assert_eq!(error.category(), "budget", "{error}");
}

/// `options()` carries `budget()` and `alias_limits()` themselves, not the crate's defaults.
#[test]
fn security_options_carry_the_pinned_budget() {
    let options = yaml::options();
    let budget = options.budget.expect("a budget is set");
    let pinned = yaml::budget();
    assert_eq!(budget.max_depth, pinned.max_depth);
    assert_eq!(budget.max_nodes, pinned.max_nodes);
    assert_eq!(budget.max_anchors, pinned.max_anchors);
    assert_eq!(budget.max_aliases, pinned.max_aliases);
    assert_eq!(budget.max_total_scalar_bytes, pinned.max_total_scalar_bytes);
    assert_eq!(
        options.alias_limits.max_replay_stack_depth,
        yaml::alias_limits().max_replay_stack_depth
    );
}

// ---- The remaining options, written out at serde-saphyr's own default ----

#[derive(Debug, Deserialize)]
struct Label {
    label: String,
}

/// Plain scalars are typed by the YAML 1.2 core schema (`no_schema: false`): a number in a
/// string field is stored as written, without being refused for want of quotes.
#[test]
fn security_no_schema_is_off() {
    assert!(!yaml::options().no_schema);
    let label: Label = yaml::from_str("label: 7\n").expect("a number reads into a string field");
    assert_eq!(label.label, "7");
}

/// `deg(180)` is text, never evaluated (`angle_conversions: false`).
#[test]
fn security_angle_conversions_are_off() {
    assert!(!yaml::options().angle_conversions);
    assert_eq!(tree("k: deg(180)\n").at("k"), &text("deg(180)"));
}

/// A plain null-like scalar reads into a `String` field as its text (`null_as_string: true`),
/// matching serde_yaml 1.5.5 (`Option<String>` still reads null as `None`).
#[test]
fn security_null_as_string_is_on() {
    #[derive(Debug, Deserialize)]
    struct OptionalName {
        name: Option<String>,
    }

    assert!(yaml::options().null_as_string);
    let read: Named = yaml::from_str("name: ~\n").expect("tilde reads into String");
    assert_eq!(read.name, "~");
    let opt: OptionalName = yaml::from_str("name: ~\n").expect("tilde reads into Option");
    assert_eq!(opt.name, None);
}

/// `reject_non_finite_typeless_float: true` (the crate default); it applies only under the
/// default `non_finite_float_policy`, and busbar's is `PassThrough`, so `.inf` reads as a float.
#[test]
#[allow(deprecated)] // pins the deprecated field at its default
fn security_non_finite_typeless_floats_are_rejected() {
    assert!(yaml::options().reject_non_finite_typeless_float);
    assert_eq!(tree("k: .inf\n").at("k"), &Value::Float(f64::INFINITY));
}

/// A tagged field name is not refused (`reject_tagged_field_names: false`).
#[test]
fn security_tagged_field_names_are_not_rejected() {
    assert!(!yaml::options().reject_tagged_field_names);
}

/// Indentation is not policed beyond YAML's own rules (`strict_indentation: false`).
#[test]
fn security_strict_indentation_is_off() {
    assert!(!yaml::options().strict_indentation);
}

/// No indentation width is required (`require_indent: Unchecked`): two widths in one document
/// read.
#[test]
fn security_require_indent_is_unchecked() {
    assert!(matches!(
        yaml::options().require_indent,
        serde_saphyr::RequireIndent::Unchecked
    ));
    let doc = tree("a:\n   b: 1\nc:\n  d: 2\n");
    assert_eq!(doc.at("a").at("b").as_u64(), Some(1));
    assert_eq!(doc.at("c").at("d").as_u64(), Some(2));
}

/// The snippet crop radius is serde-saphyr's 64; it applies only while `with_snippet` is on, and
/// busbar's is off.
#[test]
fn security_crop_radius_is_64() {
    assert_eq!(yaml::options().crop_radius, 64);
}

/// Property interpolation is bounded at 64 levels of operator text and 256 MiB of inspected
/// input; `${VAR}` is not interpolated at all (see `security_property_interpolation_and_include_stay_off`).
/// The two comment limits (`max_buffered_comment_events`, `max_total_comment_bytes`) do not exist
/// at the pinned serde-saphyr without its `comments` feature, which busbar does not enable, so
/// nothing is written or tested for them.
#[test]
fn security_property_interpolation_limits_are_pinned() {
    let budget = yaml::budget();
    assert_eq!(budget.max_property_expansion_depth, 64);
    assert_eq!(
        budget.max_total_property_interpolation_work,
        256 * 1024 * 1024
    );
}

// ---- Parser features that stay off ----

/// `${HOME}` reads as the literal text (no `properties` feature, no interpolation), and
/// `!include x` is resolved to nothing: with the `include` feature off there is no resolver, so
/// the tag is an application tag and the node reads as the tagged text `x`, as `!Custom v` does
/// (serde-saphyr `de/live_events.rs` `ensure_supported_tag`: `SfTag::Include` is a scalar tag
/// accepted when `reject_unsupported_tags` is false; `has_resolver()` is `false` without the
/// feature). If feature unification turns either feature on, this goes red.
#[test]
fn security_property_interpolation_and_include_stay_off() {
    let doc = tree("plain: ${HOME}\nquoted: '${HOME}'\nfile: !include x\n");
    assert_eq!(doc.at("plain"), &text("${HOME}"));
    assert_eq!(doc.at("quoted"), &text("${HOME}"));
    let file = doc.at("file");
    assert_eq!(yaml::tag_of(file).as_deref(), Some("!include"));
    match file {
        Value::Tag(_, inner) => assert_eq!(**inner, text("x")),
        other => panic!("`!include x` must read as a tagged text, got {other:?}"),
    }
}

// ---- PD-LIM2TA: yaml::MAX_DEPTH at and over its boundary, against the real constant ----

fn lim_nested(depth: usize) -> String {
    "[".repeat(depth) + &"]".repeat(depth)
}

#[test]
fn lim_max_depth_yaml_at_limit_accepted() {
    assert!(
        yaml::from_str::<Value>(&lim_nested(yaml::MAX_DEPTH)).is_ok(),
        "sequences nested exactly MAX_DEPTH deep are read"
    );
}

#[test]
fn lim_max_depth_yaml_over_limit_refused() {
    let error = refusal(&lim_nested(yaml::MAX_DEPTH + 1));
    assert_eq!(error.category(), "budget", "{error}");
}
