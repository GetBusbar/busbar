// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook configuration parsing (Stage-2 Subsystem 2b): top-level `hooks:` registry and per-plane attachments.

use busbar_plugin_sdk::yaml::prelude::*;

use crate::load::{document, settings_of, Settled};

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

/// Host-only grant for a hook's `need::op::CHILD` dispatch (`hooks.<name>.child_dispatch`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookChildDispatch {
    pub revision: u64,
    pub plane: String,
    pub operation: String,
    pub target: String,
    pub target_binding: String,
    pub max_input_bytes: usize,
    pub max_output_bytes: usize,
    pub max_children: u32,
    pub timeout_ms: u64,
    pub max_budget_micros: u64,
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
    pub child_dispatch: Option<HookChildDispatch>,
}

fn parse_child_dispatch(v: &Value) -> Option<HookChildDispatch> {
    let revision = v.get("revision")?.as_u64().filter(|&r| r >= 1)?;
    let plane = v.get("plane")?.as_str()?.trim().to_owned();
    let operation = v.get("operation")?.as_str()?.trim().to_owned();
    let target = v.get("target")?.as_str()?.trim().to_owned();
    let target_binding = v.get("target_binding")?.as_str()?.trim().to_owned();
    let max_input_bytes = usize::try_from(v.get("max_input_bytes")?.as_u64()?).ok()?;
    let max_output_bytes = usize::try_from(v.get("max_output_bytes")?.as_u64()?).ok()?;
    let max_children = u32::try_from(v.get("max_children")?.as_u64()?).ok()?;
    let timeout_ms = v.get("timeout_ms")?.as_u64()?;
    let max_budget_micros = v.get("max_budget_micros")?.as_u64()?;
    if plane.is_empty()
        || operation.is_empty()
        || operation.contains(char::is_whitespace)
        || target_binding.is_empty()
        || !target.starts_with('/')
        || target.contains(['\r', '\n', '#'])
        || max_input_bytes == 0
        || max_input_bytes > 1024 * 1024
        || max_output_bytes == 0
        || max_output_bytes > 1024 * 1024
        || max_children != 1
        || timeout_ms == 0
        || timeout_ms > 60_000
        || max_budget_micros == 0
    {
        return None;
    }
    Some(HookChildDispatch {
        revision,
        plane,
        operation,
        target,
        target_binding,
        max_input_bytes,
        max_output_bytes,
        max_children,
        timeout_ms,
        max_budget_micros,
    })
}

fn parse_stages(def: &Value) -> Vec<HookStage> {
    let mut out = Vec::new();
    let list = def
        .get("stages")
        .or_else(|| def.get("stage"))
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
            let settings_json = settings_of(def);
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
            let stages = parse_stages(def);
            let is_output_gate = stages.contains(&HookStage::Output)
                && !def.get("tap").and_then(Value::as_bool).unwrap_or(false);
            let on_error = if is_output_gate {
                HookOnError::FailClosed
            } else {
                match def.get("on_error").and_then(Value::as_str) {
                    Some("fail_open" | "open" | "allow" | "weighted" | "nothing") => {
                        HookOnError::FailOpen
                    }
                    Some(_) => HookOnError::FailClosed,
                    None => match grant {
                        HookGrant::Rw => HookOnError::FailClosed,
                        HookGrant::None | HookGrant::Ro => HookOnError::FailOpen,
                    },
                }
            };
            let timeout_ms = def
                .get("timeout_ms")
                .and_then(Value::as_u64)
                .filter(|&ms| ms > 0)
                .unwrap_or(5_000);
            let output_overlap_bytes = def
                .get("output_overlap_bytes")
                .and_then(Value::as_u64)
                .and_then(|v| usize::try_from(v).ok())
                .unwrap_or(256);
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
            let accept = self.accept(&["hooks", name]);
            let child_dispatch = def
                .get("child_dispatch")
                .filter(|v| !v.is_null())
                .and_then(parse_child_dispatch);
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
                child_dispatch,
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
        crate::planes::hook_names_of(doc.get(term).and_then(|b| b.get("hooks")))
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

    #[test]
    fn hooks_on_error_defaults_match_grant_matrix() {
        use super::HookOnError;
        let settled = crate::load::read(
            "config_version: 1\nauth: {chain: [anonymous]}\nhooks:\n\
             \x20 none_def: { module: webrequest }\n\
             \x20 ro_def: { module: webrequest, prompt: ro }\n\
             \x20 rw_def: { module: webrequest, prompt: rw }\n\
             \x20 explicit_nothing: { module: webrequest, prompt: rw, on_error: nothing }\n\
             \x20 explicit_reject: { module: webrequest, prompt: ro, on_error: reject }\n",
        )
        .expect("settles");
        let hooks = settled.hooks();
        let by = |n: &str| hooks.iter().find(|h| h.name == n).expect("hook").on_error;
        assert_eq!(by("none_def"), HookOnError::FailOpen);
        assert_eq!(by("ro_def"), HookOnError::FailOpen);
        assert_eq!(by("rw_def"), HookOnError::FailClosed);
        assert_eq!(by("explicit_nothing"), HookOnError::FailOpen);
        assert_eq!(by("explicit_reject"), HookOnError::FailClosed);
    }

    #[test]
    fn output_overlap_defaults_nonzero_and_output_gate_forces_fail_closed() {
        use super::HookOnError;
        let settled = crate::load::read(
            "config_version: 1\nauth: {chain: [anonymous]}\nhooks:\n\
             \x20 guard: { module: webrequest, stage: output, on_error: fail_open }\n",
        )
        .expect("settles");
        let guard = settled
            .hooks()
            .into_iter()
            .find(|h| h.name == "guard")
            .expect("guard");
        assert_eq!(guard.output_overlap_bytes, 256);
        assert_eq!(guard.on_error, HookOnError::FailClosed);
    }
}
