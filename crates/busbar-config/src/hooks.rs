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
    /// The gate has no say, and the candidates go back to config order.
    First,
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
    /// `on_error: {hook: NAME}`: the gate that runs in this one's place when it fails.
    pub fallback: Option<String>,
    /// `on_empty` other than `reject`: a restriction no candidate meets is dropped instead of refusing.
    pub keep_on_empty: bool,
    pub timeout_ms: u64,
    pub grant: HookGrant,
    /// `user: ro`: the gate is shown the caller's key id and name, and the request's end user.
    pub user: bool,
    /// The order gates run in, lowest first; equal ones keep the document's order.
    pub priority: i64,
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

impl_one! {
    /// The `child_dispatch:` grant `v`, or the field that makes it none and what that field takes.
    fn parse_child_dispatch(v: &Value) -> Result<HookChildDispatch, String> {
        let number = |key: &str, least: u64, most: u64| v.u64_of(key).filter(|n| (least..=most).contains(n)).ok_or_else(|| format!("{key} must be a whole number from {least} to {most}"));
        let text = |key: &str, fits: &dyn Fn(&str) -> bool, expected: &str| v.str_of(key).map(str::trim).filter(|s| fits(s)).map(str::to_owned).ok_or_else(|| format!("{key} must be {expected}"));
        let bytes = |key: &str| usize::try_from(number(key, 1, 1024 * 1024)?).map_err(|_| format!("{key} is too large"));
        let word = |s: &str| !s.is_empty() && !s.contains(char::is_whitespace);
        let path = |s: &str| s.starts_with('/') && !s.contains(['\r', '\n', '#']);
        let named = |s: &str| !s.is_empty();
        if v.get("max_children").and_then(Value::as_u64) != Some(1) { return Err("max_children must be 1".into()); }
        let (plane, target_binding) = (text("plane", &named, "a plane's section name")?, text("target_binding", &named, "a member or member set")?);
        let (operation, target) = (text("operation", &word, "one HTTP method")?, text("target", &path, "a path starting with `/`")?);
        let (max_input_bytes, max_output_bytes) = (bytes("max_input_bytes")?, bytes("max_output_bytes")?);
        Ok(HookChildDispatch { revision: number("revision", 1, u64::MAX)?, plane, operation, target, target_binding, max_input_bytes, max_output_bytes, max_children: 1, timeout_ms: number("timeout_ms", 1, 60_000)?, max_budget_micros: number("max_budget_micros", 1, u64::MAX)? })
    }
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
const CHILD_KEYS: &str = "revision plane operation target target_binding max_input_bytes \
    max_output_bytes max_children timeout_ms max_budget_micros";
const STAGE_KEYS: [&str; 4] = ["stages", "stage", "phase", "phases"];
const GRANT_KEYS: [&str; 3] = ["grant", "prompt", "content"];
const STAGES: &str =
    "route request routing candidate send pre_send output response notify tap post";
/// The words each hook key takes: `<key> <words>`.
const WORDS: [(&str, &str); 6] = [
    ("grant", "no none ro read_only rw read_write"),
    ("prompt", "no none ro read_only rw read_write"),
    ("content", "no none ro read_only rw read_write"),
    ("user", "no none ro read_only"),
    (
        "on_error",
        "reject fail_closed closed nothing pass weighted fail_open open allow first",
    ),
    ("on_empty", "reject weighted first"),
];
/// The projection signals this release computes, which `signals:` may ask for.
const SIGNALS: &str = "request_text_complete total_chars stream";
/// The widest window kept between two screenings.
const MAX_OVERLAP_BYTES: u64 = 4_194_304;

impl_one! {
    fn stage_of(word: &str) -> Option<HookStage> { match word { "route" | "request" | "routing" | "candidate" => Some(HookStage::Route), "send" | "pre_send" => Some(HookStage::Send), "output" => Some(HookStage::Output), "response" | "notify" | "tap" | "post" => Some(HookStage::Notify), _ => None } }
    fn stage_words(def: &Value) -> Vec<&Value> { STAGE_KEYS.into_iter().find_map(|k| def.get(k)).map_or_else(Vec::new, |l| l.as_sequence().map_or_else(|| vec![l], |s| s.iter().collect())) }
    fn stated<'v>(def: &'v Value, key: &str) -> Option<&'v Value> { def.get(key).filter(|v| !v.is_null()) }
}

impl_one! {
    /// Every `hooks.<name>` value core would otherwise read as its (often permissive) default, refused by key.
    fn judge_values(at: &str, def: &Value, out: &mut Vec<String>) {
        for (key, words) in WORDS {
            let fits = |v: &Value| v.as_str().is_some_and(|w| words.split(' ').any(|x| x == w)) || (key == "on_error" && fallback_of(v).is_some());
            let or = if key == "on_error" { ", or {hook: <name>}" } else { "" };
            if stated(def, key).is_some_and(|v| !fits(v)) { out.push(format!("{at}.{key}: expected one of {}{or}", words.replace(' ', ", "))); }
        }
        for key in ["tap", "global", "expose_message"] { if stated(def, key).is_some_and(|v| v.as_bool().is_none()) { out.push(format!("{at}.{key}: expected true or false")); } }
        let beyond = |key: &str, least: u64, most: u64| stated(def, key).is_some_and(|v| v.as_u64().is_none_or(|n| !(least..=most).contains(&n)));
        if beyond("timeout_ms", 1, u64::MAX) { out.push(format!("{at}.timeout_ms: expected a whole number of milliseconds, at least 1")); }
        if beyond("output_overlap_bytes", 0, MAX_OVERLAP_BYTES) { out.push(format!("{at}.output_overlap_bytes: expected 0 to {MAX_OVERLAP_BYTES} bytes")); }
        if stated(def, "priority").is_some_and(|v| v.as_i64().is_none()) { out.push(format!("{at}.priority: expected a whole number")); }
        let known = |v: &Value| v.as_str().is_some_and(|w| SIGNALS.split(' ').any(|s| s == w));
        if stated(def, "signals").is_some_and(|v| !v.is_sequence() || !v.items().iter().all(known)) { out.push(format!("{at}.signals: expected a list of {}", SIGNALS.replace(' ', ", "))); }
        if GRANT_KEYS.iter().filter(|k| stated(def, k).is_some()).count() > 1 { out.push(format!("{at}: name only one of {}", GRANT_KEYS.join(", "))); }
        let kinds = ["kind", "mode"].into_iter().filter_map(|k| def.str_of(k));
        let taps: Vec<bool> = kinds.map(|w| w != "gate").chain(def.bool_of("tap")).collect();
        if taps.contains(&true) && taps.contains(&false) { out.push(format!("{at}: `kind`, `mode` and `tap` contradict each other; write `kind` alone")); }
        if taps.contains(&true) && grant_of(def) == HookGrant::Rw { out.push(format!("{at}: `prompt: rw` on a tap: a tap observes and can never rewrite; write `kind: gate`, or `prompt: ro`")); }
        let Some(child) = stated(def, "child_dispatch") else { return; };
        let at = format!("{at}.child_dispatch");
        crate::rules::unknown_keys(Some(child), CHILD_KEYS, &at, out);
        out.extend(parse_child_dispatch(child).err().map(|why| format!("{at}.{why}")));
    }
}

impl_one! {
    /// Every `hooks.<name>` key core does not read, every stage word it does not know and a second stage key, refused.
    pub(crate) fn judge(doc: &Value, out: &mut Vec<String>) {
        for (name, def) in doc.map_of("hooks").into_iter().flatten() {
            let at = format!("hooks.{}", name.as_str().unwrap_or_default());
            crate::rules::unknown_keys(Some(def), HOOK_KEYS, &at, out);
            out.extend(private_reach(&at, def).err());
            judge_values(&at, def, out);
            if STAGE_KEYS.into_iter().filter(|k| def.get(*k).is_some()).count() > 1 { out.push(format!("{at}: name only one of {}", STAGE_KEYS.join(", "))); }
            if def.get("groups").filter(|v| !v.is_null()).is_some_and(|g| g.as_sequence().is_none_or(|s| s.iter().any(|v| v.as_str().is_none_or(str::is_empty)))) { out.push(format!("{at}.groups: expected a list of group names")); }
            for word in stage_words(def) { if word.as_str().and_then(stage_of).is_none() { out.push(format!("{at}.phase: unknown stage, expected one of {STAGES}")); } }
            for key in ["kind", "mode"] { if def.get(key).filter(|v| !v.is_null()).is_some_and(|k| k.as_str().is_none_or(|m| !matches!(m, "tap" | "notify" | "gate"))) { out.push(format!("{at}.{key}: expected `tap` or `gate`")); } }
            if !is_tap(def) && !stage_words(def).is_empty() && parse_stages(def).iter().all(|s| *s == HookStage::Notify) { out.push(format!("{at}.phase: a gate decides at `request`, `send` or `output`; `response` only observes, so this gate would never screen anything (state a deciding stage, or `kind: tap` to observe)")); }
            if !is_tap(def) && parse_stages(def).contains(&HookStage::Output) && stated(def, "on_error").is_some_and(|v| fallback_of(v).is_some()) { out.push(format!("{at}.on_error: an output gate always fails closed and takes no fallback hook, which would run at the request stage")); }
            if ["kind", "mode", "tap"].iter().all(|k| def.get(*k).is_none_or(Value::is_null)) { if let Some(only) = ["on_error", "on_empty"].into_iter().find(|k| def.get(*k).is_some_and(|v| !v.is_null())).or_else(|| (grant_of(def) == HookGrant::Rw).then_some("prompt: rw")) { out.push(format!("{at}: `{only}` is a gate's, but no `kind:` is written and the default is `tap`, which only observes and never blocks: write `kind: gate` (1.5.5's default), or drop it")); } }
        }
    }
    /// The hook `on_error: {hook: NAME}` names.
    fn fallback_of(on_error: &Value) -> Option<&str> { match on_error.as_mapping()?.as_slice() { [(key, name)] if key.as_str() == Some("hook") => name.as_str().filter(|n| !n.is_empty()), _ => None } }
    fn is_tap(def: &Value) -> bool { def.bool_of("tap").unwrap_or_else(|| ["kind", "mode"].into_iter().find_map(|k| def.str_of(k)) != Some("gate")) }
    fn grant_of(def: &Value) -> HookGrant { match GRANT_KEYS.into_iter().find_map(|k| def.str_of(k)) { Some("rw" | "read_write") => HookGrant::Rw, Some("ro" | "read_only") => HookGrant::Ro, _ => HookGrant::None } }
    fn parse_stages(def: &Value) -> Vec<HookStage> { let mut out = Vec::new(); for s in stage_words(def).into_iter().filter_map(|w| w.as_str().and_then(stage_of)) { if !out.contains(&s) { out.push(s); } } out }
    /// One `hooks.<name>` definition `def` as the runtime reads it (default `tap`; explicit `gate` fails closed by default).
    pub fn hook_of(name: &str, def: &Value) -> HookDef {
        let module = def.get("module").or_else(|| def.get("plugin")).and_then(Value::as_str).unwrap_or(name).to_owned();
        let tap = is_tap(def);
        let settings_json = settings_of(def);
        let grant = grant_of(def);
        let stages = parse_stages(def);
        let on_error = if stages.contains(&HookStage::Output) && !tap { HookOnError::FailClosed } else { match def.str_of("on_error") { Some("fail_open" | "open" | "allow" | "pass" | "weighted" | "nothing") => HookOnError::FailOpen, Some("first") => HookOnError::First, Some(_) => HookOnError::FailClosed, None if !tap => HookOnError::FailClosed, None => HookOnError::FailOpen } };
        let fallback = def.get("on_error").and_then(fallback_of).filter(|_| !tap).map(str::to_owned);
        let keep_on_empty = matches!(def.str_of("on_empty"), Some("weighted" | "first"));
        let (user, priority) = (matches!(def.str_of("user"), Some("ro" | "read_only")), def.get("priority").and_then(Value::as_i64).unwrap_or(0));
        let timeout_ms = def.u64_of("timeout_ms").filter(|&ms| ms > 0).unwrap_or(5_000);
        let output_overlap_bytes = def.u64_of("output_overlap_bytes").and_then(|v| usize::try_from(v).ok()).unwrap_or(16 * 1024);
        let (global, expose_message) = (def.bool_of("global").unwrap_or(false), def.bool_of("expose_message").unwrap_or(false));
        let list = |k| def.seq_of(k).into_iter().flatten().filter_map(|v| v.as_str().map(str::to_owned)).collect();
        let (groups, private_reach) = (list("groups"), private_reach("", def).unwrap_or_default());
        let accept = def.get("insecure_transport").filter(|v| !v.is_null()).and_then(|v| crate::rules::acceptance_at("", v).ok()).unwrap_or(0);
        let child_dispatch = stated(def, "child_dispatch").and_then(|v| parse_child_dispatch(v).ok());
        HookDef { name: name.to_owned(), module, settings_json, on_error, fallback, keep_on_empty, timeout_ms, grant, user, priority, output_overlap_bytes, stages, tap, global, groups, expose_message, private_reach, accept, child_dispatch }
    }
}

impl_one! {
    /// Why an `on_error: {hook: ..}` chain of `defs` would not end in a gate's answer: it names a hook no one defines (`words` are the
    /// routing words the plugins answer, always there), a hook that is no request-stage gate, or itself.
    pub fn judge_fallbacks(defs: &[HookDef], words: &[&str]) -> Vec<String> {
        let mut out = Vec::new();
        for def in defs {
            let (mut seen, mut next) = (vec![def.name.as_str()], def.fallback.as_deref());
            while let Some(name) = next.take() {
                let why = match defs.iter().find(|d| d.name == name) {
                    _ if seen.contains(&name) => "which leads back to a gate of the same chain",
                    None if words.contains(&name) => continue,
                    None => "which is not defined under `hooks:`",
                    Some(d) if d.tap => "a tap, which never decides",
                    Some(d) if d.stages.contains(&HookStage::Output) => "an output gate",
                    Some(d) => { seen.push(name); next = d.fallback.as_deref(); continue; }
                };
                out.push(format!("hooks.{}.on_error: the fallback chain names `{name}`, {why}", def.name));
            }
        }
        out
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
