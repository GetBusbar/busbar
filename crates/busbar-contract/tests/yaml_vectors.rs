// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The shared YAML security vectors (`yaml_vectors/expected.tsv`), read through
//! `busbar_contract::yaml`: every `option` and `limit` row against `options()`, every `case`
//! against the `engine:` answer. Console checks a vendored copy of the same file against its own
//! reader's `console:` answers (the file's header says how), so the two readers are held to one
//! list of security decisions, and the rows where they still differ are written down.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use busbar_contract::yaml::{self, Value};
use serde::{Deserialize, Serialize};

const VECTORS: &str = include_str!("yaml_vectors/expected.tsv");

/// `\u{hex}` in a vector's input is that character.
fn unescape(line: &str) -> String {
    let mut out = String::new();
    let mut rest = line;
    while let Some(at) = rest.find("\\u{") {
        out.push_str(&rest[..at]);
        let after = &rest[at + 3..];
        let close = after.find('}').expect("a closed \\u{..} escape");
        let code = u32::from_str_radix(&after[..close], 16).expect("hex in \\u{..}");
        out.push(char::from_u32(code).expect("a character"));
        rest = &after[close + 1..];
    }
    out.push_str(rest);
    out
}

/// The file header's canonical form of an accepted value.
fn canonical(value: &Value) -> String {
    let mut out = String::new();
    render(value, &mut out);
    out
}

fn render(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Integer(i) => {
            let _ = write!(out, "{}", i128::from(*i));
        }
        Value::Float(f) if f.is_nan() => out.push_str(".nan"),
        Value::Float(f) if f.is_infinite() => {
            out.push_str(if f.is_sign_negative() {
                "-.inf"
            } else {
                ".inf"
            });
        }
        Value::Float(f) => {
            let _ = write!(out, "{f:?}");
        }
        Value::Text(s) => quote(s, out),
        Value::Bytes(b) => {
            out.push_str("!!binary ");
            for byte in b {
                let _ = write!(out, "{byte:02x}");
            }
        }
        Value::Array(items) => {
            out.push('[');
            for (n, item) in items.iter().enumerate() {
                if n > 0 {
                    out.push_str(", ");
                }
                render(item, out);
            }
            out.push(']');
        }
        Value::Map(pairs) => {
            let mut entries: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, v)| (canonical(k), canonical(v)))
                .collect();
            entries.sort();
            out.push('{');
            for (n, (k, v)) in entries.iter().enumerate() {
                if n > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{k}: {v}");
            }
            out.push('}');
        }
        Value::Tag(id, inner) => {
            let name = yaml::tag_name(*id).unwrap_or_else(|| format!("!<{id}>"));
            let _ = write!(out, "{name} ");
            render(inner, out);
        }
        other => {
            let _ = write!(out, "{other:?}");
        }
    }
}

fn quote(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            other => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(other));
            }
        }
    }
    out.push('"');
}

#[derive(Debug, Deserialize, Serialize)]
struct StructList {
    list: Vec<String>,
}

/// One read: its canonical value, or its refusal's category.
fn read(target: &str, input: &str) -> Result<String, &'static str> {
    fn typed<T: serde::de::DeserializeOwned + Serialize>(
        input: &str,
    ) -> Result<String, &'static str> {
        let value = yaml::from_str::<T>(input).map_err(|e| e.category())?;
        Ok(canonical(
            &yaml::to_value(value).expect("a read value converts"),
        ))
    }
    match target {
        "untyped" => yaml::from_str::<Value>(input)
            .map(|v| canonical(&v))
            .map_err(|e| e.category()),
        "bool" => typed::<bool>(input),
        "u64" => typed::<u64>(input),
        "string" => typed::<String>(input),
        "map-u64" => typed::<BTreeMap<String, u64>>(input),
        "struct-list" => typed::<StructList>(input),
        other => panic!("unknown vector target {other:?}"),
    }
}

/// Whether `got` is the answer `expect` names (`ok <canonical>`, `refused`, `refused <category>`).
fn answers(expect: &str, got: &Result<String, &'static str>) -> bool {
    match (expect.split_once(' '), got) {
        (Some(("ok", want)), Ok(value)) => want == value.as_str(),
        (Some(("refused", want)), Err(category)) => want == *category,
        (None, Err(_)) => expect == "refused",
        _ => false,
    }
}

/// The engine's value of an `option` row's field, in its Debug spelling.
fn option_value(name: &str) -> String {
    let o = yaml::options();
    match name {
        "duplicate_keys" => format!("{:?}", o.duplicate_keys),
        "merge_keys" => format!("{:?}", o.merge_keys),
        "bom_inside_document_as_content" => o.bom_inside_document_as_content.to_string(),
        "strict_booleans" => o.strict_booleans.to_string(),
        "legacy_octal_numbers" => o.legacy_octal_numbers.to_string(),
        "leading_zero_numbers_as_strings" => o.leading_zero_numbers_as_strings.to_string(),
        "underscored_numbers_as_strings" => o.underscored_numbers_as_strings.to_string(),
        "lowercase_radix_prefixes_only" => o.lowercase_radix_prefixes_only.to_string(),
        "quoted_scalars_are_strings" => o.quoted_scalars_are_strings.to_string(),
        "reject_unsupported_tags" => o.reject_unsupported_tags.to_string(),
        "with_snippet" => o.with_snippet.to_string(),
        other => panic!("unknown option row {other:?}"),
    }
}

/// The engine's value of a `limit` row's field.
fn limit_value(name: &str) -> String {
    let b = yaml::options().budget.expect("a budget is set");
    let a = yaml::options().alias_limits;
    match name {
        "max_depth" => b.max_depth.to_string(),
        "max_nodes" => b.max_nodes.to_string(),
        "max_events" => b.max_events.to_string(),
        "max_aliases" => b.max_aliases.to_string(),
        "max_anchors" => b.max_anchors.to_string(),
        "max_documents" => b.max_documents.to_string(),
        "max_total_scalar_bytes" => b.max_total_scalar_bytes.to_string(),
        "max_reader_input_bytes" => b
            .max_reader_input_bytes
            .map_or_else(|| "none".to_owned(), |n| n.to_string()),
        "max_recorded_anchor_events" => b.max_recorded_anchor_events.to_string(),
        "max_recorded_anchor_bytes" => b.max_recorded_anchor_bytes.to_string(),
        "flow_nesting_limit" => b.flow_nesting_limit.to_string(),
        "simple_key_max_lookahead" => b.simple_key_max_lookahead.to_string(),
        "max_inclusion_depth" => b.max_inclusion_depth.to_string(),
        "max_merge_keys" => b.max_merge_keys.to_string(),
        "enforce_alias_anchor_ratio" => b.enforce_alias_anchor_ratio.to_string(),
        "alias_anchor_min_aliases" => b.alias_anchor_min_aliases.to_string(),
        "alias_anchor_ratio_multiplier" => b.alias_anchor_ratio_multiplier.to_string(),
        "max_total_replayed_events" => a.max_total_replayed_events.to_string(),
        "max_replay_stack_depth" => a.max_replay_stack_depth.to_string(),
        "max_alias_expansions_per_anchor" => a.max_alias_expansions_per_anchor.to_string(),
        other => panic!("unknown limit row {other:?}"),
    }
}

/// Every row of the shared vectors holds for the engine's reader; every row that differs is
/// listed. A row's `console` answer is checked for form only (Console runs it).
#[test]
fn shared_yaml_security_vectors_hold_for_the_engine() {
    let mut lines = VECTORS.lines();
    let (mut checked, mut failures) = (0usize, Vec::new());
    let mut divergent = 0usize;
    while let Some(line) = lines.next() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.as_slice() {
            ["option", name, engine, console] | ["limit", name, engine, console] => {
                let got = if fields[0] == "option" {
                    option_value(name)
                } else {
                    limit_value(name)
                };
                if got != *engine {
                    failures.push(format!(
                        "{} {name}: the engine sets {got}, the vectors say {engine}",
                        fields[0]
                    ));
                }
                if *console != "=" {
                    divergent += 1;
                }
                checked += 1;
            }
            ["case", name, target] => {
                let engine = lines
                    .next()
                    .and_then(|l| l.strip_prefix("engine: "))
                    .unwrap_or_else(|| panic!("case {name}: an `engine:` line"));
                let console = lines
                    .next()
                    .and_then(|l| l.strip_prefix("console: "))
                    .unwrap_or_else(|| panic!("case {name}: a `console:` line"));
                assert_eq!(
                    lines.next(),
                    Some("input:"),
                    "case {name}: an `input:` line"
                );
                let mut input = String::new();
                loop {
                    match lines.next() {
                        Some("end") => break,
                        Some(l) => {
                            input.push_str(&unescape(l));
                            input.push('\n');
                        }
                        None => panic!("case {name}: no `end`"),
                    }
                }
                assert!(
                    console == "="
                        || console == "refused"
                        || console.starts_with("refused ")
                        || console.starts_with("ok "),
                    "case {name}: console answer {console:?}"
                );
                if console != "=" {
                    divergent += 1;
                }
                let got = read(target, &input);
                if !answers(engine, &got) {
                    failures.push(format!(
                        "case {name} ({target}): want {engine}, the engine answers {got:?}"
                    ));
                }
                checked += 1;
            }
            _ => panic!("not a vector row: {line:?}"),
        }
    }
    assert!(checked > 40, "the vectors were read ({checked} rows)");
    assert!(
        failures.is_empty(),
        "{} of {checked} vector rows do not hold ({divergent} rows name a Console difference):\n{}",
        failures.len(),
        failures.join("\n")
    );
}
