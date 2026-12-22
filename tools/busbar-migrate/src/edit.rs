// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The comment-keeping patch writer (RC3-DESIGN §1.1 `edit.rs`): config text and the document it was read as,
//! rewritten to say the next document. Every top-level section the edit leaves equal keeps its lines byte for byte,
//! comments included; in a changed block-style section every entry the edit leaves equal keeps its lines too. A
//! changed entry is written in compact flow style on its key's line; a new section is written in block style after
//! the last one; a section the edit removes loses its key's line and its indented lines. The result is read back
//! and must say exactly the next document, else the edit is refused (nothing is written).

use std::fmt::Write as _;

use busbar_plugin_sdk::yaml::{self, prelude::*};

/// One section or entry of the text: its key, and the line range it holds (the key's line, then every line indented
/// deeper or blank or a comment, up to the next key at its own indent).
struct Span {
    key: String,
    start: usize,
    end: usize,
}

/// The indentation of `line` (spaces), `None` for a blank or comment-only line.
fn indent(line: &str) -> Option<usize> {
    let line = line.trim_end_matches('\r');
    let body = line.trim_start_matches(' ');
    (!body.is_empty() && !body.starts_with('#')).then(|| line.len() - body.len())
}

/// The key a mapping line at its indent starts with (quotes taken off), `None` for a sequence item or no key.
fn key_of(line: &str) -> Option<String> {
    let body = line.trim_end_matches('\r').trim_start_matches(' ');
    if body.starts_with('-') {
        return None;
    }
    let quoted = |q: char| {
        let rest = body.strip_prefix(q)?;
        let end = rest.find(q)?;
        rest.get(end + 1..)?
            .trim_start()
            .starts_with(':')
            .then(|| rest.get(..end).map(str::to_owned))?
    };
    if let Some(key) = quoted('"').or_else(|| quoted('\'')) {
        return Some(key);
    }
    let at = body
        .find(": ")
        .or_else(|| body.strip_suffix(':').map(str::len))?;
    let key = body.get(..at)?.trim_end();
    (!key.is_empty() && !key.contains(['{', '[', '#'])).then(|| key.to_owned())
}

/// The spans of the keys at exactly `at` indent in `lines[from..to]`.
fn spans(lines: &[&str], from: usize, to: usize, at: usize) -> Vec<Span> {
    let mut out: Vec<Span> = Vec::new();
    for n in from..to {
        let line = lines.get(n).copied().unwrap_or_default();
        if indent(line) != Some(at) {
            continue;
        }
        let Some(key) = key_of(line) else { continue };
        if let Some(last) = out.last_mut() {
            last.end = n;
        }
        out.push(Span {
            key,
            start: n,
            end: to,
        });
    }
    out
}

/// The end of a span's own lines: its trailing blank and comment lines belong to what follows.
fn own_end(lines: &[&str], span: &Span) -> usize {
    let mut end = span.end;
    while end > span.start + 1 && indent(lines.get(end - 1).copied().unwrap_or_default()).is_none()
    {
        end -= 1;
    }
    end
}

/// Whether `text` needs quotes to read back as the same string.
fn needs_quotes(text: &str) -> bool {
    let reserved = [
        "true", "false", "null", "~", "yes", "no", "on", "off", "y", "n",
    ];
    // How YAML's own numbers start that `f64` does not read.
    let numeric = ["0x", "0o", "0b", ".inf", ".nan"];
    text.is_empty()
        || reserved.iter().any(|r| r.eq_ignore_ascii_case(text))
        || numeric.iter().any(|n| {
            text.get(..n.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(n))
        })
        || text.parse::<f64>().is_ok()
        || text.starts_with(|c: char| {
            !(c.is_ascii_alphanumeric() || matches!(c, '_' | '/' | '.' | '$'))
        })
        || !text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '$' | '@'))
}

/// `value` in compact flow style.
pub(crate) fn flow(value: &Value, out: &mut String) {
    match value {
        Value::Map(pairs) => {
            out.push('{');
            for (n, (k, v)) in pairs.iter().enumerate() {
                if n > 0 {
                    out.push_str(", ");
                }
                flow(k, out);
                out.push_str(": ");
                flow(v, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (n, item) in items.iter().enumerate() {
                if n > 0 {
                    out.push_str(", ");
                }
                flow(item, out);
            }
            out.push(']');
        }
        Value::Text(text) if !needs_quotes(text) => out.push_str(text),
        Value::Text(_) => busbar_config::load::json(value, out),
        Value::Tag(_, inner) => flow(inner, out),
        Value::Float(f) if f.is_finite() => {
            let s = f.to_string();
            out.push_str(&s);
            if !s.contains(['.', 'e', 'E']) {
                out.push_str(".0");
            }
        }
        other => busbar_config::load::json(other, out),
    }
}

/// One entry line: `key: <flow>` at `at` spaces.
fn entry(key: &str, value: &Value, at: usize, out: &mut String) {
    out.push_str(&" ".repeat(at));
    flow(&Value::Text(key.to_owned()), out);
    out.push_str(": ");
    flow(value, out);
    out.push('\n');
}

/// A new top-level section in block style (a mapping's entries one per line), or one flow line.
fn section(key: &str, value: &Value, out: &mut String) {
    match value {
        Value::Map(pairs) if !pairs.is_empty() => {
            flow(&Value::Text(key.to_owned()), out);
            out.push_str(":\n");
            for (k, v) in pairs {
                entry(k.as_str().unwrap_or_default(), v, 2, out);
            }
        }
        _ => entry(key, value, 0, out),
    }
}

/// Pushes `lines[from..to]`, each with its newline.
fn keep(lines: &[&str], from: usize, to: usize, out: &mut String) {
    for line in lines.get(from..to).unwrap_or_default() {
        out.push_str(line);
        out.push('\n');
    }
}

/// The mapping `value` holds, empty for anything else.
fn pairs(value: &Value) -> &[(Value, Value)] {
    value.as_mapping().map_or(&[][..], Vec::as_slice)
}

/// The value under `key` in `pairs`.
fn at<'v>(pairs: &'v [(Value, Value)], key: &str) -> Option<&'v Value> {
    pairs
        .iter()
        .find(|(k, _)| k.as_str() == Some(key))
        .map(|(_, v)| v)
}

/// A changed section: its block-style entries patched one by one, else the whole section written again.
fn patch_section(
    lines: &[&str],
    span: &Span,
    at_indent: usize,
    old: &Value,
    new: &Value,
    out: &mut String,
) {
    let end = own_end(lines, span);
    let head = lines.get(span.start).copied().unwrap_or_default();
    let comment = |(_, rest): (&str, &str)| rest.trim_start().starts_with('#');
    let block = head.trim_end().ends_with(':') || head.split_once(": ").is_some_and(comment);
    let child =
        (span.start + 1..end).find_map(|n| indent(lines.get(n).copied().unwrap_or_default()));
    let (Some(child), true, true) = (child, block, new.is_map() && old.is_map()) else {
        if at_indent == 0 {
            section(&span.key, new, out);
        } else {
            entry(&span.key, new, at_indent, out);
        }
        keep(lines, end, span.end, out);
        return;
    };
    let entries = spans(lines, span.start + 1, end, child);
    keep(
        lines,
        span.start,
        entries.first().map_or(end, |e| e.start),
        out,
    );
    let (was, next) = (pairs(old), pairs(new));
    for item in &entries {
        match (at(was, &item.key), at(next, &item.key)) {
            (_, None) => keep(lines, own_end(lines, item), item.end, out),
            (Some(before), Some(after)) if yaml::same_tree(before, after) => {
                keep(lines, item.start, item.end, out);
            }
            (Some(before), Some(after)) if before.is_map() && after.is_map() => {
                patch_section(lines, item, child, before, after, out);
            }
            (_, Some(after)) => {
                entry(&item.key, after, child, out);
                keep(lines, own_end(lines, item), item.end, out);
            }
        }
    }
    for (k, v) in next {
        let key = k.as_str().unwrap_or_default();
        if !entries.iter().any(|e| e.key == key) {
            entry(key, v, child, out);
        }
    }
    keep(lines, end, span.end, out);
}

/// `text` (read as `old`) rewritten to say `new`, its first key `config_version: <stamp>` when `stamp` is given.
/// `Err`: the patched text would not read back as `new` (an authored shape this writer cannot keep).
pub fn patch(text: &str, old: &Value, new: &Value, stamp: Option<u64>) -> Result<String, String> {
    // A line keeps its `\r`, so a kept line is written with the ending it had.
    let lines: Vec<&str> = text
        .split_inclusive('\n')
        .map(|line| line.strip_suffix('\n').unwrap_or(line))
        .collect();
    let sections = spans(&lines, 0, lines.len(), 0);
    let mut out = String::with_capacity(text.len() + 256);
    let first = sections.first().map_or(lines.len(), |s| s.start);
    keep(&lines, 0, first, &mut out);
    if let Some(stamp) = stamp {
        let _ = writeln!(out, "config_version: {stamp}");
    }
    let (was, next) = (pairs(old), pairs(new));
    for span in &sections {
        if stamp.is_some() && span.key == "config_version" {
            keep(&lines, own_end(&lines, span), span.end, &mut out);
            continue;
        }
        match (at(was, &span.key), at(next, &span.key)) {
            (_, None) => keep(&lines, own_end(&lines, span), span.end, &mut out),
            (Some(before), Some(after)) if yaml::same_tree(before, after) => {
                keep(&lines, span.start, span.end, &mut out);
            }
            (before, Some(after)) => {
                patch_section(
                    &lines,
                    span,
                    0,
                    before.unwrap_or(&Value::Null),
                    after,
                    &mut out,
                );
            }
        }
    }
    for (k, v) in next {
        let key = k.as_str().unwrap_or_default();
        let written = sections.iter().any(|s| s.key == key);
        if !written && !(stamp.is_some() && key == "config_version") {
            section(key, v, &mut out);
        }
    }
    // Text that ends every line in CRLF keeps it on the lines written here.
    if text.contains("\r\n") && !text.replace("\r\n", "").contains('\n') {
        out = out.replace("\r\n", "\n").replace('\n', "\r\n");
    }
    let read: Value = yaml::from_str(&out).map_err(|e| e.to_string())?;
    let mut want = new.clone();
    if let (Some(stamp), Some(map)) = (stamp, want.as_mapping_mut()) {
        map.insert_key(Value::Text("config_version".into()), Value::from(stamp));
    }
    if !yaml::same_tree(&read, &want) {
        return Err("could not keep config.yaml's authored text".to_owned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `text` patched to read as `next`.
    fn patched(text: &str, next: &str) -> String {
        let old: Value = yaml::from_str(text).expect("the old document");
        let new: Value = yaml::from_str(next).expect("the new document");
        patch(text, &old, &new, None).expect("patched")
    }

    #[test]
    fn an_equal_document_keeps_its_bytes() {
        for text in ["a: 1\n# c\nb: {c: 2}\n", "a: 1\r\n\r\nb: 2\r\n"] {
            assert_eq!(patched(text, text), text);
        }
    }

    #[test]
    fn fix1_a_crlf_document_stays_crlf() {
        let text = "# head\r\nkept: 1 # note\r\nb:\r\n  # why\r\n  x: 1\r\n  z: 2\r\n";
        let old: Value = yaml::from_str(text).expect("the old document");
        let new: Value = yaml::from_str("kept: 1\nb: {x: 1, z: 3}\n").expect("the new document");
        let out = patch(text, &old, &new, None).expect("patched");
        assert_eq!(
            out,
            "# head\r\nkept: 1 # note\r\nb:\r\n  # why\r\n  x: 1\r\n  z: 3\r\n"
        );
    }

    #[test]
    fn fix1_a_comment_on_a_section_head_keeps_the_section_patched() {
        let text = "providers: # prod\n  # keep me\n  a: {x: 1}\n  b: {x: 2}\n";
        let old: Value = yaml::from_str(text).expect("the old document");
        let new: Value =
            yaml::from_str("providers: {a: {x: 1}, b: {x: 3}}\n").expect("the new document");
        let out = patch(text, &old, &new, None).expect("patched");
        assert_eq!(
            out,
            "providers: # prod\n  # keep me\n  a: {x: 1}\n  b: {x: 3}\n"
        );
    }

    #[test]
    fn fix1_text_that_reads_as_a_number_is_quoted() {
        for text in ["0x1F", "0o17", ".inf", ".nan", ".INF"] {
            let mut out = String::from("k: ");
            flow(&Value::Text(text.to_owned()), &mut out);
            let read: Value = yaml::from_str(&out).expect("parse");
            assert_eq!(read.get("k").and_then(Value::as_str), Some(text), "{out}");
        }
    }
}
