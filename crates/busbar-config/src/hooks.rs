// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hook configuration parsing: top-level `hooks:` registry and per-plane attachments.

use crate::load::{settings_of, DocExt as _, Settled};
use busbar_plugin_sdk::net::ReachOrigin;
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
    pub private_reach: Vec<ReachOrigin>,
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

/// The `private_reach` list written at `at`: exact origins, each once. A refusal never echoes the written value.
pub(crate) fn private_reach(at: &str, def: &Value) -> Result<Vec<ReachOrigin>, String> {
    let mut out: Vec<ReachOrigin> = Vec::new();
    let Some(written) = def.get("private_reach").filter(|v| !v.is_null()) else {
        return Ok(out);
    };
    let list = written.as_sequence().ok_or_else(|| {
        format!("BUSBAR-3166: {at}.private_reach: expected a list of exact origins")
    })?;
    for (i, entry) in list.iter().enumerate() {
        let read = entry
            .as_str()
            .ok_or("an entry is text")
            .and_then(ReachOrigin::parse);
        match read {
            Ok(origin) if !out.contains(&origin) => out.push(origin),
            Ok(_) => {
                return Err(format!(
                    "BUSBAR-3166: {at}.private_reach[{i}]: repeats an earlier origin"
                ))
            }
            Err(why) => return Err(format!("BUSBAR-3166: {at}.private_reach[{i}]: {why}")),
        }
    }
    Ok(out)
}

const HOOK_KEYS: &str =
    "module plugin settings kind mode tap phase phases stage stages prompt grant content \
    user on_error on_empty timeout_ms priority signals output_overlap_bytes expose_message \
    global groups private_reach insecure_transport child_dispatch";
const STAGE_KEYS: [&str; 4] = ["stages", "stage", "phase", "phases"];
const STAGES: &str =
    "route request routing candidate send pre_send output response notify tap post";

impl_one! {
    fn stage_of(word: &str) -> Option<HookStage> { match word { "route" | "request" | "routing" | "candidate" => Some(HookStage::Route), "send" | "pre_send" => Some(HookStage::Send), "output" => Some(HookStage::Output), "response" | "notify" | "tap" | "post" => Some(HookStage::Notify), _ => None } }
    fn stage_words(def: &Value) -> Vec<&Value> { STAGE_KEYS.into_iter().find_map(|k| def.get(k)).map_or_else(Vec::new, |l| l.as_sequence().map_or_else(|| vec![l], |s| s.iter().collect())) }
}

impl_one! {
    /// Every `hooks.<name>` key core does not read, every stage word it does not know and a second stage key, refused.
    pub(crate) fn judge(doc: &Value, out: &mut Vec<String>) {
        for (name, def) in doc.map_of("hooks").into_iter().flatten() {
            let at = format!("hooks.{}", name.as_str().unwrap_or_default());
            crate::rules::unknown_keys(Some(def), HOOK_KEYS, &at, out);
            out.extend(private_reach(&at, def).err());
            if STAGE_KEYS.into_iter().filter(|k| def.get(*k).is_some()).count() > 1 { out.push(format!("{at}: name only one of {}", STAGE_KEYS.join(", "))); }
            if def.get("groups").filter(|v| !v.is_null()).is_some_and(|g| g.as_sequence().is_none_or(|s| s.iter().any(|v| v.as_str().is_none_or(str::is_empty)))) { out.push(format!("{at}.groups: expected a list of group names")); }
            for word in stage_words(def) { if word.as_str().and_then(stage_of).is_none() { out.push(format!("{at}.phase: unknown stage, expected one of {STAGES}")); } }
            for key in ["kind", "mode"] { if def.get(key).filter(|v| !v.is_null()).is_some_and(|k| k.as_str().is_none_or(|m| !matches!(m, "tap" | "notify" | "gate"))) { out.push(format!("{at}.{key}: expected `tap` or `gate`")); } }
            if !is_tap(def) && !stage_words(def).is_empty() && parse_stages(def).iter().all(|s| *s == HookStage::Notify) { out.push(format!("{at}.phase: a gate decides at `request`, `send` or `output`; `response` only observes, so this gate would never screen anything (state a deciding stage, or `kind: tap` to observe)")); }
            if ["kind", "mode", "tap"].iter().all(|k| def.get(*k).is_none_or(Value::is_null)) { if let Some(only) = ["on_error", "on_empty"].into_iter().find(|k| def.get(*k).is_some_and(|v| !v.is_null())).or_else(|| (grant_of(def) == HookGrant::Rw).then_some("prompt: rw")) { out.push(format!("{at}: `{only}` is a gate's, but no `kind:` is written and the default is `tap`, which only observes and never blocks: write `kind: gate` (1.5.5's default), or drop it")); } }
        }
    }
    fn is_tap(def: &Value) -> bool { def.bool_of("tap").unwrap_or_else(|| def.get("kind").or_else(|| def.get("mode")).and_then(Value::as_str) != Some("gate")) }
    fn grant_of(def: &Value) -> HookGrant { match def.get("grant").or_else(|| def.get("prompt")).or_else(|| def.get("content")).and_then(Value::as_str) { Some("rw" | "read_write") => HookGrant::Rw, Some("ro" | "read_only") => HookGrant::Ro, _ => HookGrant::None } }
    fn parse_stages(def: &Value) -> Vec<HookStage> { let mut out = Vec::new(); for s in stage_words(def).into_iter().filter_map(|w| w.as_str().and_then(stage_of)) { if !out.contains(&s) { out.push(s); } } out }
    /// One `hooks.<name>` definition `def` as the runtime reads it (default `tap`; explicit `gate` fails closed by default).
    pub fn hook_of(name: &str, def: &Value) -> HookDef {
        let module = def.get("module").or_else(|| def.get("plugin")).and_then(Value::as_str).unwrap_or(name).to_owned();
        let tap = is_tap(def);
        let settings_json = settings_of(def);
        let grant = grant_of(def);
        let stages = parse_stages(def);
        let on_error = if stages.contains(&HookStage::Output) && !tap { HookOnError::FailClosed } else { match def.str_of("on_error") { Some("fail_open" | "open" | "allow" | "pass" | "weighted" | "nothing") => HookOnError::FailOpen, Some(_) => HookOnError::FailClosed, None if !tap => HookOnError::FailClosed, None => HookOnError::FailOpen } };
        let timeout_ms = def.u64_of("timeout_ms").filter(|&ms| ms > 0).unwrap_or(5_000);
        let output_overlap_bytes = def.u64_of("output_overlap_bytes").and_then(|v| usize::try_from(v).ok()).unwrap_or(16 * 1024);
        let (global, expose_message) = (def.bool_of("global").unwrap_or(false), def.bool_of("expose_message").unwrap_or(false));
        let list = |k| def.seq_of(k).into_iter().flatten().filter_map(|v| v.as_str().map(str::to_owned)).collect();
        let (groups, private_reach) = (list("groups"), private_reach("", def).unwrap_or_default());
        let accept = def.get("insecure_transport").filter(|v| !v.is_null()).and_then(|v| crate::rules::acceptance_at("", v).ok()).unwrap_or(0);
        let child_dispatch = def.get("child_dispatch").filter(|v| !v.is_null()).and_then(parse_child_dispatch);
        HookDef { name: name.to_owned(), module, settings_json, on_error, timeout_ms, grant, output_overlap_bytes, stages, tap, global, groups, expose_message, private_reach, accept, child_dispatch }
    }
}

impl_one! {
    impl Settled {
        /// Configured top-level `hooks.<name>` definitions, in document order.
        pub fn hooks(&self) -> Vec<HookDef> { self.named("hooks", |name, def| Some(hook_of(name, def))) }
        /// Whether `telemetry.enabled` is true (default true unless explicitly `false`).
        #[must_use]
        pub fn telemetry_enabled(&self) -> bool { self.document().at_bool("telemetry", "enabled").unwrap_or(true) }
        /// Hook names explicitly attached under `<term>.hooks`.
        pub fn plane_hooks(&self, term: &str) -> Vec<String> { crate::planes::hook_names_of(self.document().path(term, "hooks")) }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn one_hook_definition_reads_as_the_runtime_reads_it() {
        use busbar_plugin_sdk::yaml::{self, prelude::*};
        let def = yaml::from_str::<Value>("kind: gate\nphase: [output]\non_error: fail_open\n")
            .expect("a hook");
        let hook = super::hook_of("guard", &def);
        assert_eq!(
            hook.module, "guard",
            "no module: the plugin named after the hook"
        );
        assert!(!hook.tap);
        assert_eq!(
            hook.on_error,
            super::HookOnError::FailClosed,
            "an output gate fails closed"
        );
    }

    #[test]
    fn hook_kind_tap_marks_tap_true() {
        let settled = crate::load::read(
            "config_version: 1\nauth: {chain: [anonymous]}\nhooks:\n  t:\n    module: webrequest\n    kind: tap\n  default_tap:\n    module: webrequest\n  g:\n    module: webrequest\n    kind: gate\n",
        )
        .expect("settles");
        let hooks = settled.hooks();
        assert_eq!(hooks.len(), 3);
        assert!(hooks[0].tap, "kind: tap must set tap=true");
        assert!(hooks[1].tap, "omitted kind must default to tap=true");
        assert!(!hooks[2].tap, "kind: gate must set tap=false");
    }

    #[test]
    fn hooks_on_error_defaults_match_grant_matrix() {
        use super::HookOnError;
        let settled = crate::load::read(
            "config_version: 1\nauth: {chain: [anonymous]}\nhooks:\n\
             \x20 tap_def: { module: webrequest }\n\
             \x20 gate_none: { module: webrequest, kind: gate }\n\
             \x20 gate_ro: { module: webrequest, kind: gate, prompt: ro }\n\
             \x20 gate_rw: { module: webrequest, kind: gate, prompt: rw }\n\
             \x20 explicit_nothing: { module: webrequest, kind: gate, prompt: rw, on_error: nothing }\n\
             \x20 explicit_reject: { module: webrequest, kind: gate, prompt: ro, on_error: reject }\n",
        )
        .expect("settles");
        let hooks = settled.hooks();
        let by = |n: &str| hooks.iter().find(|h| h.name == n).expect("hook").on_error;
        assert_eq!(by("tap_def"), HookOnError::FailOpen);
        assert_eq!(by("gate_none"), HookOnError::FailClosed);
        assert_eq!(by("gate_ro"), HookOnError::FailClosed);
        assert_eq!(by("gate_rw"), HookOnError::FailClosed);
        assert_eq!(by("explicit_nothing"), HookOnError::FailOpen);
        assert_eq!(by("explicit_reject"), HookOnError::FailClosed);
    }

    #[test]
    fn output_overlap_defaults_nonzero_and_output_gate_forces_fail_closed() {
        use super::HookOnError;
        let settled = crate::load::read(
            "config_version: 1\nauth: {chain: [anonymous]}\nhooks:\n\
             \x20 guard: { module: webrequest, kind: gate, stage: output, on_error: fail_open }\n",
        )
        .expect("settles");
        let guard = settled
            .hooks()
            .into_iter()
            .find(|h| h.name == "guard")
            .expect("guard");
        assert_eq!(guard.output_overlap_bytes, 16 * 1024);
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

    #[test]
    fn send_gate_defaults_fail_closed_and_guardrails_passes_settings_through() {
        use super::HookOnError;
        let ok = crate::load::read(
            "config_version: 1\nlisten: 127.0.0.1:8080\nauth: {chain: [anonymous]}\nhooks:\n\
             \x20 guardrails: { kind: gate, stage: send, prompt: ro }\n\
             \x20 shadow: { module: guardrails, stage: output, prompt: ro }\n\
             \x20 open_send: { module: webrequest, kind: gate, stage: send, prompt: ro, on_error: pass }\n",
        )
        .expect("settles");
        assert!(ok.refusals.is_empty(), "{:?}", ok.refusals);
        let hooks = ok.hooks();
        let gr = hooks.iter().find(|h| h.name == "guardrails").expect("gr");
        assert_eq!(gr.module, "guardrails");
        assert!(!gr.tap);
        assert_eq!(gr.on_error, HookOnError::FailClosed);
        assert_eq!(gr.settings_json, "{}");
        let sh = hooks.iter().find(|h| h.name == "shadow").expect("shadow");
        assert!(sh.tap, "omitted kind defaults to tap");
        assert_eq!(sh.settings_json, "{}");
        let op = hooks.iter().find(|h| h.name == "open_send").expect("open");
        assert_eq!(op.on_error, HookOnError::FailOpen);

        for bad_cfg in [
            "hooks:\n  g: { module: guardrails, kind: enforce, stage: send, prompt: ro }\n",
            "hooks:\n  t: { module: guardrails, kind: monitor, stage: send, prompt: ro }\n",
        ] {
            let doc = format!("config_version: 1\nauth: {{chain: [anonymous]}}\n{bad_cfg}");
            let s = crate::load::read(&doc).expect("settles");
            assert!(
                s.refusals
                    .iter()
                    .any(|r| r.contains("expected `tap` or `gate`")),
                "must refuse invalid kind: {bad_cfg} -> {:?}",
                s.refusals
            );
        }
    }

    #[test]
    fn universal_module_defaults_to_instance_key_across_all_named_maps() {
        let doc = "config_version: 1\nplugins: { enabled: true }\n\
            identity-providers:\n  oidc: {}\n  corp_sso: { module: oidc }\n\
            auth: { chain: [oidc, corp_sso] }\n\
            hooks:\n  guardrails: { kind: tap, stage: send, prompt: ro }\n  strict_pii: { module: guardrails, kind: gate, stage: send, prompt: ro }\n\
            secrets:\n  env: {}\n  prod_vault: { module: vault }\n\
            export:\n  otlp: { streams: [logs] }\n  audit_file: { module: file, streams: [audit] }\n";
        let settled = crate::load::read(doc).expect("settles");
        assert_eq!(settled.plugins.hooks, vec!["guardrails", "guardrails"]);
        assert!(settled
            .plugins
            .identity
            .contains(&("oidc".into(), "oidc".into())));
        assert!(settled
            .plugins
            .identity
            .contains(&("corp_sso".into(), "oidc".into())));
        let hooks = settled.hooks();
        assert_eq!(hooks[0].module, "guardrails");
        assert_eq!(hooks[1].module, "guardrails");
        let secrets = settled.secrets();
        assert_eq!(secrets[0].module, "env");
        assert_eq!(secrets[1].module, "vault");
        let exports = settled.exports();
        assert_eq!(exports[0].module, "otlp");
        assert_eq!(exports[1].module, "file");
    }
}
