// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook configuration parsing (Stage-2 Subsystem 2b): top-level `hooks:` registry and per-plane attachments.

use busbar_plugin_sdk::yaml::prelude::*;

use crate::load::{document, json, Settled};

/// Failure policy when a hook faults or times out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookOnError {
    FailClosed,
    FailOpen,
}

/// Content-access grant for `STAGE_SEND` / `STAGE_OUTPUT` hooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookGrant {
    None,
    Ro,
    Rw,
}

/// Pipeline stages where a hook may execute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HookStage {
    Route,
    Send,
    Output,
    Notify,
}

/// One top-level `hooks.<name>` definition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookDef {
    pub name: String,
    pub module: String,
    pub settings_json: String,
    pub on_error: HookOnError,
    pub timeout_ms: u64,
    pub grant: HookGrant,
    pub output_overlap_bytes: usize,
    pub stages: Vec<HookStage>,
    pub tap: bool,
    pub global: bool,
    pub expose_message: bool,
    pub private_reach: Vec<String>,
    pub accept: u8,
}

fn parse_stages(def: &Value) -> Vec<HookStage> {
    let mut out = Vec::new();
    let list = def
        .get("stages")
        .or_else(|| def.get("phase"))
        .or_else(|| def.get("phases"));
    let push_word = |word: &str, out: &mut Vec<HookStage>| {
        let stage = match word {
            "route" | "request" | "routing" => Some(HookStage::Route),
            "send" | "pre_send" => Some(HookStage::Send),
            "output" => Some(HookStage::Output),
            "response" | "notify" | "tap" | "post" => Some(HookStage::Notify),
            _ => None,
        };
        if let Some(s) = stage {
            if !out.contains(&s) {
                out.push(s);
            }
        }
    };
    if let Some(seq) = list.and_then(Value::as_sequence) {
        for item in seq {
            if let Some(word) = item.as_str() {
                push_word(word, &mut out);
            }
        }
    } else if let Some(word) = list.and_then(Value::as_str) {
        push_word(word, &mut out);
    }
    out
}

impl Settled {
    /// Configured top-level `hooks.<name>` definitions, in document order.
    pub fn hooks(&self) -> Vec<HookDef> {
        let Ok(doc) = document(&self.source.0) else {
            return Vec::new();
        };
        let Some(entries) = doc.get("hooks").and_then(Value::as_mapping) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(entries.len());
        for (name, def) in entries {
            let Some(name) = name.as_str() else {
                continue;
            };
            let module = def
                .get("module")
                .or_else(|| def.get("plugin"))
                .and_then(Value::as_str)
                .unwrap_or(name)
                .to_owned();
            let mut settings_json = String::new();
            match def.get("settings").filter(|v| !v.is_null()) {
                Some(v) => json(v, &mut settings_json),
                None => settings_json.push_str("{}"),
            }
            let on_error = match def.get("on_error").and_then(Value::as_str) {
                Some("fail_open" | "open" | "allow") => HookOnError::FailOpen,
                _ => HookOnError::FailClosed,
            };
            let timeout_ms = def
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .filter(|&ms| ms > 0)
                .unwrap_or(5_000);
            let grant = match def
                .get("grant")
                .or_else(|| def.get("prompt"))
                .or_else(|| def.get("content"))
                .and_then(Value::as_str)
            {
                Some("rw" | "read_write") => HookGrant::Rw,
                Some("ro" | "read_only") => HookGrant::Ro,
                _ => HookGrant::None,
            };
            let output_overlap_bytes = def
                .get("output_overlap_bytes")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(0);
            let tap = def.get("tap").and_then(Value::as_bool).unwrap_or_else(|| {
                def.get("mode")
                    .or_else(|| def.get("kind"))
                    .and_then(Value::as_str)
                    .is_some_and(|m| m == "tap" || m == "notify")
            });
            let global = def.get("global").and_then(Value::as_bool).unwrap_or(false);
            let expose_message = def
                .get("expose_message")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let private_reach = def
                .get("private_reach")
                .and_then(Value::as_sequence)
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            let stages = parse_stages(def);
            let accept = self.accept(&["hooks", name]);
            out.push(HookDef {
                name: name.to_owned(),
                module,
                settings_json,
                on_error,
                timeout_ms,
                grant,
                output_overlap_bytes,
                stages,
                tap,
                global,
                expose_message,
                private_reach,
                accept,
            });
        }
        out
    }

    /// Whether `telemetry.enabled` is true (default true unless explicitly `false`).
    #[must_use]
    pub fn telemetry_enabled(&self) -> bool {
        document(&self.source.0)
            .ok()
            .and_then(|d| {
                d.get("telemetry")
                    .and_then(|t| t.get("enabled"))
                    .and_then(Value::as_bool)
            })
            .unwrap_or(true)
    }

    /// Hook names explicitly attached under `<term>.hooks`.
    pub fn plane_hooks(&self, term: &str) -> Vec<String> {
        let Ok(doc) = document(&self.source.0) else {
            return Vec::new();
        };
        let Some(hooks) = doc.get(term).and_then(|b| b.get("hooks")) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(seq) = hooks.as_sequence() {
            for item in seq {
                if let Some(name) = item
                    .as_str()
                    .or_else(|| item.get("name").and_then(Value::as_str))
                {
                    out.push(name.to_owned());
                }
            }
        } else if let Some(map) = hooks.as_mapping() {
            for (_, v) in map {
                if let Some(seq) = v.as_sequence() {
                    for item in seq {
                        if let Some(name) = item
                            .as_str()
                            .or_else(|| item.get("name").and_then(Value::as_str))
                        {
                            out.push(name.to_owned());
                        }
                    }
                } else if let Some(name) = v.as_str() {
                    out.push(name.to_owned());
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn hook_kind_tap_marks_tap_true() {
        let settled = crate::load::read(
            "config_version: 1\nauth: {chain: [anonymous]}\nhooks:\n  t:\n    module: webrequest\n    kind: tap\n",
        )
        .expect("settles");
        let hooks = settled.hooks();
        assert_eq!(hooks.len(), 1);
        assert!(hooks[0].tap, "kind: tap must set tap=true");
    }
}
