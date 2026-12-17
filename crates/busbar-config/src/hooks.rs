// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook configuration parsing (Stage-2 Subsystem 2b): top-level `hooks:` registry and per-plane attachments.

use crate::load::{settings_of, DocExt as _, Settled};
use busbar_plugin_sdk::yaml::prelude::*;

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
    pub groups: Vec<String>,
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

/// The keys a `hooks.<name>` definition takes.
const HOOK_KEYS: &str = "module plugin settings kind mode tap phase phases stage stages prompt grant content \
    user on_error on_empty timeout_ms priority signals output_window_bytes output_overlap_bytes expose_message \
    global groups private_reach insecure_transport child_dispatch";
/// The keys naming a hook's stages: one of them, never several.
const STAGE_KEYS: [&str; 4] = ["stages", "stage", "phase", "phases"];
/// The stage words a hook's `phase` may name.
const STAGES: &str =
    "route request routing candidate send pre_send output response notify tap post";

impl_one! {
    /// A stage word's stage: the one decoder validation and [`parse_stages`] share.
    fn stage_of(word: &str) -> Option<HookStage> { match word { "route" | "request" | "routing" | "candidate" => Some(HookStage::Route), "send" | "pre_send" => Some(HookStage::Send), "output" => Some(HookStage::Output), "response" | "notify" | "tap" | "post" => Some(HookStage::Notify), _ => None } }
    /// The words of a hook's stage key (a sequence, or one word).
    fn stage_words(def: &Value) -> Vec<&Value> { STAGE_KEYS.into_iter().find_map(|k| def.get(k)).map_or_else(Vec::new, |l| l.as_sequence().map_or_else(|| vec![l], |s| s.iter().collect())) }
}

/// Every `hooks.<name>` key core does not read, every stage word it does not know and a second stage key, refused.
pub(crate) fn judge(doc: &Value, out: &mut Vec<String>) {
    for (name, def) in doc.map_of("hooks").into_iter().flatten() {
        let at = format!("hooks.{}", name.as_str().unwrap_or_default());
        crate::rules::unknown_keys(Some(def), HOOK_KEYS, &at, out);
        if STAGE_KEYS
            .into_iter()
            .filter(|k| def.get(*k).is_some())
            .count()
            > 1
        {
            out.push(format!("{at}: name only one of {}", STAGE_KEYS.join(", ")));
        }
        if let Some(g) = def.get("groups").filter(|v| !v.is_null()) {
            let ok = g
                .as_sequence()
                .is_some_and(|s| s.iter().all(|v| v.as_str().is_some_and(|s| !s.is_empty())));
            if !ok {
                out.push(format!("{at}.groups: expected a list of group names"));
            }
        }
        for word in stage_words(def) {
            if word.as_str().and_then(stage_of).is_none() {
                out.push(format!(
                    "{at}.phase: unknown stage, expected one of {STAGES}"
                ));
            }
        }
    }
}

impl_one! {
    fn parse_stages(def: &Value) -> Vec<HookStage> { let mut out = Vec::new(); for s in stage_words(def).into_iter().filter_map(|w| w.as_str().and_then(stage_of)) { if !out.contains(&s) { out.push(s); } } out }
}

/// One `hooks.<name>` definition `def` as the runtime reads it (module default, output gate fail-closed).
pub fn hook_of(name: &str, def: &Value) -> HookDef {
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
    let tap = def.bool_of("tap").unwrap_or_else(|| {
        def.get("mode")
            .or_else(|| def.get("kind"))
            .and_then(Value::as_str)
            .is_some_and(|m| m == "tap" || m == "notify")
    });
    let is_output_gate = stages.contains(&HookStage::Output) && !tap;
    let on_error = if is_output_gate {
        HookOnError::FailClosed
    } else {
        match def.str_of("on_error") {
            Some("fail_open" | "open" | "allow" | "weighted" | "nothing") => HookOnError::FailOpen,
            Some(_) => HookOnError::FailClosed,
            None => match grant {
                HookGrant::Rw => HookOnError::FailClosed,
                HookGrant::None | HookGrant::Ro => HookOnError::FailOpen,
            },
        }
    };
    let timeout_ms = def
        .u64_of("timeout_ms")
        .filter(|&ms| ms > 0)
        .unwrap_or(5_000);
    let output_overlap_bytes = def
        .u64_of("output_overlap_bytes")
        .and_then(|v| usize::try_from(v).ok())
        .unwrap_or(256);
    let (global, expose_message) = (
        def.bool_of("global").unwrap_or(false),
        def.bool_of("expose_message").unwrap_or(false),
    );
    let list = |k| {
        def.seq_of(k)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    };
    let (groups, private_reach) = (list("groups"), list("private_reach"));
    let accept = def
        .get("insecure_transport")
        .filter(|v| !v.is_null())
        .and_then(|v| crate::rules::acceptance_at("", v).ok())
        .unwrap_or(0);
    let child_dispatch = def
        .get("child_dispatch")
        .filter(|v| !v.is_null())
        .and_then(parse_child_dispatch);
    HookDef {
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
        groups,
        expose_message,
        private_reach,
        accept,
        child_dispatch,
    }
}

impl Settled {
    /// Configured top-level `hooks.<name>` definitions, in document order.
    pub fn hooks(&self) -> Vec<HookDef> {
        self.named("hooks", |name, def| Some(hook_of(name, def)))
    }

    /// Whether `telemetry.enabled` is true (default true unless explicitly `false`).
    #[must_use]
    pub fn telemetry_enabled(&self) -> bool {
        self.document()
            .at_bool("telemetry", "enabled")
            .unwrap_or(true)
    }

    /// Hook names explicitly attached under `<term>.hooks`.
    pub fn plane_hooks(&self, term: &str) -> Vec<String> {
        crate::planes::hook_names_of(self.document().path(term, "hooks"))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn one_hook_definition_reads_as_the_runtime_reads_it() {
        use busbar_plugin_sdk::yaml::{self, prelude::*};
        let def =
            yaml::from_str::<Value>("phase: [output]\non_error: fail_open\n").expect("a hook");
        let hook = super::hook_of("guard", &def);
        assert_eq!(
            hook.module, "guard",
            "no module: the plugin named after the hook"
        );
        assert_eq!(
            hook.on_error,
            super::HookOnError::FailClosed,
            "an output gate fails closed"
        );
    }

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

    #[test]
    fn hook_groups_scope_is_accepted_and_non_list_is_refused() {
        let settled = crate::load::read(
            "config_version: 1\nauth: {chain: [anonymous]}\nhooks:\n\
             \x20 pii: { module: webrequest, groups: [engineering] }\n",
        )
        .expect("settles");
        assert!(
            !settled.refusals.iter().any(|r| r.contains("hooks.pii")),
            "hooks.<name>.groups must be accepted: {:?}",
            settled.refusals
        );
        let bad = crate::load::read(
            "config_version: 1\nauth: {chain: [anonymous]}\nhooks:\n\
             \x20 pii: { module: webrequest, groups: 123 }\n",
        )
        .expect("settles");
        assert!(
            bad.refusals.iter().any(|r| r.contains("hooks.pii")),
            "non-list hooks.<name>.groups must be refused: {:?}",
            bad.refusals
        );
    }
}
