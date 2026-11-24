// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE 1.5.5 HOOK WIRE, REPLY SIDE: what the HOST still reads of a hook's 1.5.5 JSON after the hook

/// Per-entry cap on label pairs (a labeled series stays small — cardinality guard).
pub const MAX_METRIC_LABELS: usize = 8;
/// Metric-help length cap (chars), sanitized through `sanitize_cap` before exposure.
pub const MAX_METRIC_HELP_CHARS: usize = 200;
/// Display-hint + label-value caps (same sanitize rule as help).
pub const MAX_METRIC_LABEL_CHARS: usize = 64;
/// Display-unit cap (chars).
pub const MAX_METRIC_UNIT_CHARS: usize = 16;

/// Validate a hook-reported metric NAME or LABEL KEY: `^[a-z][a-z0-9_]{0,63}$`. Anything else is
pub fn valid_metric_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b'a'..=b'z'))
        && name.len() <= 64
        && bytes.all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// Char-boundary-safe sanitize + cap (`String::truncate` takes BYTES and panics off a
pub fn sanitize_cap(raw: &str, n: usize) -> String {
    raw.chars().filter(kept).take(n).collect()
}

/// The characters [`sanitize_cap`] keeps: no control characters, no line/paragraph separators,
/// zero-width or bidi-override formatting, and no BOM.
fn kept(c: &char) -> bool {
    !c.is_control()
        && !matches!(
            *c,
            '\u{2028}'
                | '\u{2029}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Which plugin-supplied text a cap applies to. A closed set, so it is safe as a metric label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TextField {
    /// A hook's reject message ([`REJECT_MESSAGE_MAX_CHARS`]).
    RejectMessage,
    /// A metric's `help` ([`MAX_METRIC_HELP_CHARS`]).
    MetricHelp,
    /// A metric's `label` display hint ([`MAX_METRIC_LABEL_CHARS`]).
    MetricLabel,
    /// A metric's `unit` ([`MAX_METRIC_UNIT_CHARS`]).
    MetricUnit,
    /// A metric label VALUE ([`MAX_METRIC_LABEL_CHARS`]).
    MetricLabelValue,
    /// A plugin diagnostic's message.
    DiagMessage,
    /// A plugin diagnostic's field value.
    DiagField,
}

impl TextField {
    /// Every field, in declaration order.
    pub const ALL: [TextField; 7] = [
        TextField::RejectMessage,
        TextField::MetricHelp,
        TextField::MetricLabel,
        TextField::MetricUnit,
        TextField::MetricLabelValue,
        TextField::DiagMessage,
        TextField::DiagField,
    ];

    /// The field's stable name, as a log field and a metric label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            TextField::RejectMessage => "reject_message",
            TextField::MetricHelp => "metric_help",
            TextField::MetricLabel => "metric_label",
            TextField::MetricUnit => "metric_unit",
            TextField::MetricLabelValue => "metric_label_value",
            TextField::DiagMessage => "diag_message",
            TextField::DiagField => "diag_field",
        }
    }

    const fn index(self) -> usize {
        self as usize
    }
}

/// The cuts one parse made, per [`TextField`]: how many values were over their cap, and the longest
/// of them. Every length is the SANITISED length in chars (control and format characters removed,
/// before the cap), not the raw length on the wire.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TextCuts {
    cuts: [(u32, usize); 7],
}

impl TextCuts {
    /// Notes one value of `field` cut from `sanitised_chars` chars.
    pub fn record(&mut self, field: TextField, sanitised_chars: usize) {
        let (count, max_sanitised) = &mut self.cuts[field.index()];
        *count = count.saturating_add(1);
        *max_sanitised = (*max_sanitised).max(sanitised_chars);
    }

    /// Each field that was cut at least once: `(field, count, max_sanitised)`.
    pub fn iter(&self) -> impl Iterator<Item = (TextField, u32, usize)> + '_ {
        TextField::ALL
            .into_iter()
            .zip(self.cuts)
            .filter(|(_, (count, _))| *count > 0)
            .map(|(field, (count, max_sanitised))| (field, count, max_sanitised))
    }

    /// No value was cut.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cuts.iter().all(|(count, _)| *count == 0)
    }
}

/// [`sanitize_cap`], also returning the sanitised length in chars when it was over `n` (the value
/// was cut), else `None`. One pass: the first `n` kept chars are collected, the rest only counted.
pub fn sanitize_cap_counted(raw: &str, n: usize) -> (String, Option<usize>) {
    let mut out = String::new();
    let mut sanitised = 0usize;
    for c in raw.chars().filter(kept) {
        if sanitised < n {
            out.push(c);
        }
        sanitised += 1;
    }
    (out, (sanitised > n).then_some(sanitised))
}

/// [`sanitize_reject_message`], also returning the sanitised length in chars when it was over
/// [`REJECT_MESSAGE_MAX_CHARS`], else `None`. A cut is reported even when the kept text is all
/// whitespace and the default message is returned instead.
pub fn sanitize_reject_message_counted(raw: &str) -> (String, Option<usize>) {
    let (message, cut) = sanitize_cap_counted(raw, REJECT_MESSAGE_MAX_CHARS);
    if message.trim().is_empty() {
        (REJECT_MESSAGE_DEFAULT.to_string(), cut)
    } else {
        (message, cut)
    }
}

use crate::hooks::RewriteReply;

/// The top-level keys a `rewrite` reply may carry. Any other key makes the reply invalid, never
/// ignored: a hook that sends a key core does not read would otherwise be bypassed silently.
pub const REWRITE_REPLY_KEYS: [&str; 2] = ["messages", "definitions"];

/// Parse the untyped `rewrite` value fail-closed: it must be an object with only
/// [`REWRITE_REPLY_KEYS`], a nonempty `messages` array, and an optional `definitions` array (absent
/// or `null` is empty). Any other shape returns `None`, so the caller keeps the original body.
pub fn parse_rewrite(value: &serde_json::Value) -> Option<RewriteReply> {
    crate::stage_probe::tick(crate::stage_probe::Derive::ProjectCopy);
    if value
        .as_object()?
        .keys()
        .any(|key| !REWRITE_REPLY_KEYS.contains(&key.as_str()))
    {
        return None;
    }
    let messages: Vec<serde_json::Value> = value.get("messages")?.as_array()?.clone();
    if messages.is_empty() {
        return None;
    }
    let definitions = match value.get("definitions") {
        None | Some(serde_json::Value::Null) => Vec::new(),
        Some(t) => t.as_array()?.clone(),
    };
    Some(RewriteReply {
        messages,
        definitions,
    })
}

/// Reject-status clamp range + fallback: any status outside 400..=499 becomes 403.
pub const REJECT_STATUS_DEFAULT: u16 = 403;

/// Clamp a hook-supplied reject status to the client-error range: anything outside 400..=499
pub fn clamp_reject_status(status: u16) -> u16 {
    if (400..=499).contains(&status) {
        status
    } else {
        REJECT_STATUS_DEFAULT
    }
}
/// Reject-message length cap (chars). Long enough for a real reason, short enough for an error body.
pub const REJECT_MESSAGE_MAX_CHARS: usize = 300;
/// Reject-message fallback when the hook sends none (or nothing survives sanitizing).
pub const REJECT_MESSAGE_DEFAULT: &str = "Request rejected by the routing policy.";

/// Sanitize a reject message for the client error body AND the operator log line: strip control
pub fn sanitize_reject_message(raw: &str) -> String {
    sanitize_reject_message_counted(raw).0
}

#[cfg(test)]
mod bc2_rewrite_tests {
    use super::*;

    #[test]
    fn non_array_definitions_is_refused() {
        let v = serde_json::json!({"messages":[{}],"definitions":"x"});
        assert!(parse_rewrite(&v).is_none());
        assert!(parse_rewrite(&serde_json::json!({"messages":[{}],"definitions":null})).is_some());
    }

    /// 1.6.0 renamed the 1.5.5 reply key `tools` to `definitions`. A reply still carrying the old key
    /// is refused, whatever it holds: a hook stripping definitions with `"tools": []` must not be
    /// ignored while the original definitions stay.
    #[test]
    fn old_key_tools_is_refused() {
        for old in [
            serde_json::json!([]),
            serde_json::json!(null),
            serde_json::json!([{}]),
        ] {
            let v = serde_json::json!({"messages":[{}],"tools":old});
            assert!(parse_rewrite(&v).is_none(), "{v}");
        }
        let both = serde_json::json!({"messages":[{}],"definitions":[],"tools":[]});
        assert!(parse_rewrite(&both).is_none());
    }

    #[test]
    fn unknown_key_is_refused_and_known_keys_parse() {
        let v = serde_json::json!({"messages":[{}],"extra":1});
        assert!(parse_rewrite(&v).is_none());
        assert!(parse_rewrite(&serde_json::json!(["messages"])).is_none());
        let ok = parse_rewrite(&serde_json::json!({"messages":[{}],"definitions":[{"n":1}]}))
            .expect("known keys parse");
        assert_eq!(ok.definitions, vec![serde_json::json!({"n":1})]);
    }
}
