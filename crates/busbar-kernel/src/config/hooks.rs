// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use serde::{Deserialize, Serialize};

use super::groups::GroupCfg;
use super::PolicyOnError;

/// One entry in the top-level `hooks:` NAMED-DEFINITION map (1.5.3). The map KEY is the hook
/// INSTANCE id (the name a member set or the all-member sets list references); this value says which plugin backs
/// it and how it is scoped. The SAME `module` may back MULTIPLE named hooks (e.g. `pii-eng` and
/// `pii-all`, same module, different `groups:`) — the name is the instance, the module is just the
/// plugin. `groups:`/`phase:` are the SELECTION axes: a hook fires only for callers in its `groups:`
/// scope, at the pipeline stages in its `phase:` list. The remaining fields are the existing hook
/// role/projection vocabulary (`kind`, `prompt`, `on_error`, …). `deny_unknown_fields`: a typo'd key
/// fails boot, never a silent no-op. Converted to a runtime [`HookCfg`] registry entry by
/// busbar-core's `hook_cfg_from_def` (`module:` → `plugin:`); `groups:`/`phase:` carry onto the
/// `HookCfg`.
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HookDefCfg {
    /// The `kind: hook` PLUGIN backing this named hook (by signed-manifest name/alias). REQUIRED,
    /// non-empty; an unresolvable/wrong-kind reference is a fail-closed plugin-preflight error.
    pub module: String,

    /// The module's own opaque settings (busbar never interprets them; pushed to the plugin via
    /// `configure`).
    #[serde(default)]
    pub settings: busbar_contract::plugin_settings::Settings,
    /// SCOPE: the caller groups this hook fires for. Omit or `[]` = ALL callers. A USER is a leaf
    /// group (e.g. `user:bob`); membership walks the `groups:` tree (self OR any ancestor).
    #[serde(default)]
    pub groups: Vec<String>,
    /// PHASE: the pipeline stages this hook fires at, generalizing the tap's single `at:` value to a list. An omitted `phase:` means only the four fixed [`CORE_HOOK_PHASES`], never every future stage. A named definition carries no legacy `at:`, and the resolved set is exposed as `fires_at` through [`HookCfg::resolved_stages`].
    ///
    ///
    ///
    ///
    ///
    #[serde(default)]
    pub phase: Vec<HookStage>,
    /// The hook's MODE: `gate` (fire-and-wait) or `tap` (fire-and-forget). Default `gate` (a named
    /// hook attached to a member set is a decision point by default).
    #[serde(default)]
    pub kind: Option<HookKind>,
    /// Gate decision deadline in ms (default 1).
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Output gate only: the streamed hold-back window in bytes ([`HookCfg::output_window_bytes`]).
    #[serde(default)]
    pub output_window_bytes: Option<u64>,
    /// Gate failure posture (`reject` | `nothing` | named fallback chain). Default `reject` for a
    /// `prompt: rw` hook and an output gate, `nothing` otherwise ([`HookCfg::on_error`]).
    #[serde(default)]
    pub on_error: Option<OnErrorCfg>,
    /// Gate restrict empty-intersection behavior.
    #[serde(default)]
    pub on_empty: Option<PolicyOnError>,
    /// PROMPT access grant (`no` | `ro` | `rw`).
    #[serde(default)]
    pub prompt: Option<PromptAccess>,
    /// Explicitly requested typed signals; omission grants no additional signal.
    #[serde(default, deserialize_with = "busbar_contract::signal::configured")]
    pub signals: Vec<busbar_contract::signal::Signal>,
    /// Caller-identity access grant (`no` | `ro`).
    #[serde(default)]
    pub user: Option<UserAccess>,
    /// Ordering key (default 0).
    #[serde(default)]
    pub priority: Option<u16>,
    /// `insecure_transport` beside `module` (TRANSPORT-SECURITY-POLICY §4), as written: parsed and stripped by
    /// [`super::min3::parse_min3`].
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    pub insecure_transport: Option<busbar_contract::yaml::Value>,
    /// `private_reach` beside `module` (H-OUTBOUND-AUTHZ §3.10): the exact origins this instance may reach at a
    /// private or loopback address, as written; parsed and stripped by [`super::min3::parse_min3`].
    #[serde(default, deserialize_with = "busbar_contract::yaml::untyped_option")]
    pub private_reach: Option<busbar_contract::yaml::Value>,
    /// DESIGN-REFINE section 23: the one child request core runs for this hook (`need::op::CHILD`),
    /// on the serving plane's root term, route and member the operator names here. Core's key, never
    /// part of `settings`; judged by [`crate::hook_child::check_grant`]. Absent = no child.
    #[serde(default)]
    pub child_dispatch: Option<crate::hook_child::Grant>,
    /// Whether the MESSAGE of this gate's `reject` reaches the caller (sanitized, capped at
    /// 300 bytes, appended to core's policy text). Default `false`:
    /// a refusal is stated in core's words only, so nothing a hook says leaks to a caller unless the
    /// operator chose to show it.
    #[serde(default)]
    pub expose_message: bool,
}

pub type HookDefs = indexmap::IndexMap<String, HookDefCfg>;

/// A structured `on_error:` value: a reserved keyword stays BARE
/// (`nothing` | `weighted` | `reject` | `first`); a fallback-hook reference is `{ hook: <name> }`.
#[derive(Debug, Clone, PartialEq)]
pub enum OnErrorCfg {
    /// One of the reserved terminals (see [`on_error_terminal`]).
    Terminal(String),
    /// A fallback hook reference.
    Hook(String),
}

impl OnErrorCfg {
    pub fn as_name(&self) -> &str {
        match self {
            OnErrorCfg::Terminal(s) | OnErrorCfg::Hook(s) => s,
        }
    }
}

impl<'de> Deserialize<'de> for OnErrorCfg {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct HookRefBody {
            hook: String,
        }

        let value = busbar_contract::yaml::untyped(deserializer)?;
        match value {
            busbar_contract::yaml::Value::Text(word) => {
                if on_error_terminal(&word).is_some() {
                    Ok(OnErrorCfg::Terminal(word))
                } else {
                    Err(serde::de::Error::custom(format!(
                        "on_error keyword '{word}' is not one of the reserved terminals \
                         (nothing | weighted | reject | first); a fallback HOOK is referenced \
                         structured: `on_error: {{ hook: {word} }}`"
                    )))
                }
            }
            v @ busbar_contract::yaml::Value::Map(_) => {
                let body: HookRefBody =
                    busbar_contract::yaml::from_value(v).map_err(serde::de::Error::custom)?;
                if body.hook.trim().is_empty() {
                    return Err(serde::de::Error::custom(
                        "on_error: { hook: … } must name a non-empty hook",
                    ));
                }
                Ok(OnErrorCfg::Hook(body.hook))
            }
            _ => Err(serde::de::Error::custom(
                "on_error is a bare terminal (nothing | weighted | reject | first) or a \
                 structured hook reference `{ hook: <name> }`",
            )),
        }
    }
}

/// A hook's MODE — the `kind:` key. A hook is one thing; `tap`/`gate` just say whether busbar waits
/// for a reply. `tap` = fire-and-forget (watch). `gate` = fire-and-wait (decide: nothing / reject /
/// restrict / order / rewrite). Only a gate can influence dispatch; a gate named in a member set's `hooks:`
/// list must be `kind: gate`.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HookKind {
    Tap,
    Gate,
}

/// A hook's PROMPT access grant (`prompt:`) — the trust ladder for request content, monotonic
/// `no ⊂ ro ⊂ rw`. DEFAULT `no` (shape-only; no prompt text leaves the process). `ro` sends the
/// prompt for READ-ONLY inspection (PII screening, guardrails, audit). `rw` additionally lets a GATE
/// return a `rewrite` arm that mutates the body (compression, redaction) — rewrite REQUIRES read, so
/// it is the top rung of the SAME ladder, not a separate flag. Immutable after registration.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PromptAccess {
    #[default]
    No,
    Ro,
    Rw,
}

impl PromptAccess {
    pub fn sends_prompt(self) -> bool {
        !matches!(self, PromptAccess::No)
    }

    pub fn can_rewrite(self) -> bool {
        matches!(self, PromptAccess::Rw)
    }
}

/// A hook's caller-IDENTITY access grant (`user:`). `no` (default) = no identity in the payload; `ro`
/// = the governance key id/name (NEVER the secret) + the body end-user field. No `rw`: identity is
/// established by the auth plugin and hooks never rewrite it. Immutable after registration.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UserAccess {
    #[default]
    No,
    Ro,
}

impl UserAccess {
    pub fn sends_user(self) -> bool {
        matches!(self, UserAccess::Ro)
    }
}

/// A pipeline stage a hook names in `phase:`. The four core stages are what a TAP observes and are
/// inert on a gate. `output` is the one gate stage: a gate whose `phase:` is `[output]` is an OUTPUT
/// GATE, which screens what the upstream answered before the caller receives it (docs/hooks.md, "Output gates").
/// It is not a core stage, so an omitted `phase:` never reaches it.
#[derive(Debug, Deserialize, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HookStage {
    Request,
    Candidate,
    Routing,
    Response,
    Output,
}

impl HookStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            HookStage::Request => "request",
            HookStage::Candidate => "candidate",
            HookStage::Routing => "routing",
            HookStage::Response => "response",
            HookStage::Output => "output",
        }
    }
}

pub const ALL_HOOK_STAGES: &[HookStage] = &[
    HookStage::Request,
    HookStage::Candidate,
    HookStage::Routing,
    HookStage::Response,
    HookStage::Output,
];

pub const CORE_HOOK_PHASES: &[HookStage] = &[
    HookStage::Request,
    HookStage::Candidate,
    HookStage::Routing,
    HookStage::Response,
];

/// The `on_error` a hook that names none runs under. A `prompt: rw` hook fails closed (`reject`): a
/// rewrite that cannot be applied must not relay the content it was meant to change (issue #460).
/// Every other grant keeps `nothing`.
pub fn default_on_error(prompt: PromptAccess) -> &'static str {
    if prompt.can_rewrite() {
        ON_ERROR_REJECT
    } else {
        ON_ERROR_NOTHING
    }
}

pub const ON_ERROR_WEIGHTED: &str = "weighted";
pub const ON_ERROR_REJECT: &str = "reject";
pub const ON_ERROR_FIRST: &str = "first";

pub const ON_ERROR_NOTHING: &str = "nothing";

pub fn on_error_terminal(name: &str) -> Option<PolicyOnError> {
    match name {
        ON_ERROR_WEIGHTED | ON_ERROR_NOTHING => Some(PolicyOnError::Weighted),
        ON_ERROR_REJECT => Some(PolicyOnError::Reject),
        ON_ERROR_FIRST => Some(PolicyOnError::First),
        _ => None,
    }
}

/// The only hook names core reserves of its own: the `on_error` terminals. Every other reserved word
/// belongs to an admitted plugin (see [`is_reserved_hook_name`]); core lists none.
pub const RESERVED_HOOK_NAMES: &[&str] = &[
    ON_ERROR_WEIGHTED,
    ON_ERROR_REJECT,
    ON_ERROR_FIRST,
    ON_ERROR_NOTHING,
];

/// Whether `name` cannot name a hook: an `on_error` terminal, the operator's auth word, or a word an
/// admitted hook image declares of itself (`D_WORD`), so a hook can never shadow a declared word.
pub fn is_reserved_hook_name(name: &str) -> bool {
    RESERVED_HOOK_NAMES.contains(&name)
        || (!name.is_empty() && name == super::operator_provider())
        || crate::preflight::builtin_ordering_known(name)
}

/// RETIRING (ARCH-E13): the 1.5.5 hook-name word space, kept only until its readers (the
/// `config` re-export and two frozen-word tests) move to [`is_reserved_hook_name`]; then deleted.
/// Nothing at run time reads it.
pub const FROZEN_HOOK_NAME_WORD_SPACE: &[&str] = &[
    "cheapest",
    "fastest",
    "first",
    "least_busy",
    "nothing",
    "reject",
    "tokens",
    "usage",
    "weighted",
];

/// The runtime hook registry as config owns it: hook name to definition, read at boot and reload.
pub type HookRegistry = std::collections::HashMap<String, HookCfg>;

/// A named entry in the top-level `hooks:` registry — a single hook (tap or gate) and the `kind: hook`
/// PLUGIN that backs it. A hook is a plugin behind the plugin ABI: exactly ONE `plugin:`
/// reference names the signed plugin (by manifest name/alias), loaded like a store/auth plugin. Shared runtime knobs carry over
/// from the 1.2.1 policy block. A member set references a GATE by name via its `hook:` key; global taps/gates
/// via `global_hooks:` (or inline `global: true`).
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct HookCfg {
    /// The hook's MODE: `tap` (fire-and-forget) or `gate` (fire-and-wait, returns a reply arm).
    pub kind: HookKind,

    /// The `kind: hook` PLUGIN backing this hook, by signed-manifest name or alias — resolved against
    /// the same validated plugin registry every plugin kind loads through (fail-closed: an
    /// unresolvable or wrong-kind reference refuses to boot). Required and non-empty.
    ///
    /// Serialized as `module`, matching the other plugin-backed configuration sections.
    #[serde(rename = "module")]
    pub plugin: String,

    /// Hard wall-clock deadline for a gate decision, in milliseconds (default 1). An in-process gate
    /// is microseconds; RAISE it for a hook plugin that does real work (a store, network or upstream call).
    /// On timeout the decision is coerced to `on_error` and the request proceeds.
    #[serde(default = "default_policy_timeout_ms")]
    pub timeout_ms: u64,
    /// OUTPUT gate only (`phase: [output]`): the hold-back window of a STREAMED answer, in bytes the
    /// client is handed. Core holds the pieces of a stream until this many bytes are held (or the stream
    /// ends), screens their output, then releases them; what a window released stays released if a
    /// later window is refused. A unit screened by several output gates holds the smallest window.
    /// Absent: [`DEFAULT_OUTPUT_WINDOW_BYTES`], the most one output document may carry. 1 to that bound;
    /// any other value, or the key on a hook that is not an output gate, is refused at load.
    #[serde(default)]
    pub output_window_bytes: Option<u64>,
    /// Fallback when a GATE times out/errors/saturates, or its rewrite cannot be applied — a NAME
    /// resolved against the same registry as any hook. Absent: `reject` for an output gate, else
    /// [`default_on_error`] for this hook's `prompt` grant (`reject` for `rw`, `nothing` otherwise); read it through
    /// [`HookCfg::on_error`]. Reserved terminals:
    /// `nothing` (do not participate — a failing gate drops out and cannot displace another gate's
    /// verdict; the posture for non-routing gates like compressors) | `weighted` (same behavior,
    /// named as the ordering floor) | `reject` (fail closed — security gates set this) | `first`.
    /// Any other name is a
    /// fallback HOOK (another gate, or a word an admitted hook image declares) fired when this one fails; its
    /// own `on_error` chains further, and boot validation proves every chain terminates (unknown
    /// names, taps, and cycles are boot errors).
    #[serde(default)]
    pub on_error: Option<String>,
    /// PROMPT access grant: `no` (default, shape-only) | `ro` (read prompt content) | `rw` (read +
    /// may `rewrite` the body). The single trust ladder for request content; `rw` is how a gate is
    /// granted rewrite. Immutable after registration. `rw` on a tap is a config error.
    #[serde(default)]
    pub prompt: PromptAccess,
    /// Caller-IDENTITY access grant: `no` (default) | `ro` (governance key id/name — never the secret
    /// — + body end-user field). Enables route-by-who gates. Immutable after registration.
    #[serde(default)]
    pub user: UserAccess,
    /// Hook ordering key (default 0). Orders the rewrite transform chain and the phase-2 decision
    /// chain (which reject surfaces; which order is "last" — see design-hooks-v2). Ascending;
    /// ties keep globals before member set gates, then config order.
    #[serde(default)]
    pub priority: u16,
    /// GATE restrict empty-intersection behavior (default `reject`, fail-closed; `weighted` is the
    /// advisory escape — the gate's restriction is skipped). Applied per gate in the phase-2
    /// reconcile.
    #[serde(default)]
    pub on_empty: Option<PolicyOnError>,
    /// OPAQUE settings map pushed to the hook via the `configure` op: sent to the plugin at
    /// load and re-pushed (commit-on-ack) by `PATCH /api/v1/admin/hooks/{name}/settings`. Busbar
    /// never interprets the contents.
    #[serde(default)]
    pub settings: busbar_contract::plugin_settings::Settings,
    /// The "decision observability" DECLARED-SIGNAL surface: the typed
    /// [`busbar_contract::signal::Signal`] catalog entries this hook wants computed + projected onto its own
    /// wire payload. Default empty (no signal beyond the always-on core fields) — the zero-cost
    /// default this whole design protects. Parsed via `Signal`'s own `#[serde(rename_all =
    /// "snake_case")]` derive, so an unrecognized name is a BOOT-TIME config error (this struct is
    /// `deny_unknown_fields`; a typo'd catalog name fails closed at parse, never a silent runtime
    /// no-op) — the "plugin references the typed `Signal` constant" contract, expressed here as
    /// the canonical name of that constant rather than a free-typed string a human could misspell
    /// undetected. The native binding of this hook carries these signals as its call's `RequestedSignals`;
    /// declaring a signal here is necessary AND sufficient for it to be projected to this hook.
    #[serde(default, deserialize_with = "busbar_contract::signal::configured")]
    pub signals: Vec<busbar_contract::signal::Signal>,
    /// Fire on EVERY request — inline sugar for adding this name to `global_hooks:`. Default false.
    #[serde(default)]
    pub global: bool,
    /// Mark this hook as THE default — the base a member set inherits when it names no hook of its own.
    /// REPLACEMENT semantics (unlike `global:`, which is an overlay ON TOP of the base): a `default`
    /// hook becomes the base, so the compiled-in backstop (`weighted`) is not used. Exactly like
    /// `auth: [sso]` means the built-in `tokens` is not loaded. AT MOST ONE hook may set `default:
    /// true` (boot AND every admin apply → error naming both); 0 ⇒ the compiled-in backstop. Only an
    /// ordering hook (one that returns `order`) is a meaningful default. Default false. The native bindings give this hook to every member set whose base is unnamed.
    #[serde(default)]
    pub default: bool,
    /// 1.5.3 named-hook SCOPE: the caller groups this hook fires for. A hook fires only for a request
    /// whose caller belongs to one of these groups (self OR any ancestor in the `groups:` tree — a
    /// USER is a leaf group, e.g. `user:bob`). EMPTY (the default) = ALL callers (unscoped). Populated
    /// from the top-level `hooks:` definition map's `groups:` key; consulted at firing time by
    /// [`caller_in_hook_groups`]. Immutable after registration.
    #[serde(default)]
    pub groups: Vec<String>,
    /// The pipeline stages this hook observes. An empty list selects the fixed core stages.
    /// One-shot migration normalizes an old single-stage selection into this list.
    #[serde(default)]
    pub phase: Vec<HookStage>,
    /// The hook definition's `child_dispatch` grant (DESIGN-REFINE section 23), carried from
    /// [`HookDefCfg::child_dispatch`]. `None` = the hook's CHILD step is DENIED. Immutable after
    /// registration.
    #[serde(default)]
    pub child_dispatch: Option<crate::hook_child::Grant>,
    /// Carried from [`HookDefCfg::expose_message`]: this gate's reject MESSAGE reaches the caller.
    #[serde(default)]
    pub expose_message: bool,
}
impl HookCfg {
    /// Borrow the exact authoring representation under concrete kernel authority.
    pub fn authoring<'a>(
        &'a self,
        seal: &'a busbar_contract::caps::KernelSeal,
    ) -> impl Serialize + 'a {
        #[derive(Serialize)]
        struct View<'a, F0: Serialize> {
            kind: &'a HookKind,
            #[serde(rename = "module")]
            plugin: &'a String,
            timeout_ms: &'a u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            output_window_bytes: &'a Option<u64>,
            on_error: &'a str,
            prompt: &'a PromptAccess,
            user: &'a UserAccess,
            priority: &'a u16,
            on_empty: &'a Option<PolicyOnError>,
            settings: F0,
            signals: &'a Vec<busbar_contract::signal::Signal>,
            global: &'a bool,
            default: &'a bool,
            groups: &'a Vec<String>,
            phase: &'a Vec<HookStage>,
            #[serde(skip_serializing_if = "Option::is_none")]
            child_dispatch: &'a Option<crate::hook_child::Grant>,
            #[serde(skip_serializing_if = "is_false")]
            expose_message: &'a bool,
        }
        fn is_false(value: &&bool) -> bool {
            !**value
        }
        View {
            kind: &self.kind,
            plugin: &self.plugin,
            timeout_ms: &self.timeout_ms,
            output_window_bytes: &self.output_window_bytes,
            on_error: self.on_error(),
            prompt: &self.prompt,
            user: &self.user,
            priority: &self.priority,
            on_empty: &self.on_empty,
            settings: self.settings.authoring(seal),
            signals: &self.signals,
            global: &self.global,
            default: &self.default,
            groups: &self.groups,
            phase: &self.phase,
            child_dispatch: &self.child_dispatch,
            expose_message: &self.expose_message,
        }
    }
}

impl HookCfg {
    /// The `on_error` this hook runs under: the configured one, else the default for its `prompt`
    /// grant ([`default_on_error`]).
    pub fn on_error(&self) -> &str {
        self.on_error.as_deref().unwrap_or_else(|| {
            if self.is_output_gate() {
                ON_ERROR_REJECT
            } else {
                default_on_error(self.prompt)
            }
        })
    }

    /// Whether this hook screens output: it names the `output` stage. Such a hook is held to
    /// [`crate::config_validate::validate_output_gate`] at load and fails closed by default.
    pub fn is_output_gate(&self) -> bool {
        self.phase.contains(&HookStage::Output)
    }

    /// This output gate's streamed hold-back window in bytes (its `output_window_bytes`, else
    /// [`DEFAULT_OUTPUT_WINDOW_BYTES`]); load refuses any value outside 1 to that bound.
    pub fn output_window(&self) -> u64 {
        self.output_window_bytes
            .unwrap_or(DEFAULT_OUTPUT_WINDOW_BYTES)
    }

    /// Whether this is a gate that runs fail-open on defaults alone: no `on_error` of its own, a
    /// prompt grant that does not fail closed, and the default deadline. Such a gate silently drops
    /// out when it is slow (BUSBAR-3173).
    pub fn fails_open_by_default(&self) -> bool {
        self.kind == HookKind::Gate
            && self.on_error.is_none()
            && self.on_error() == ON_ERROR_NOTHING
            && self.timeout_ms == DEFAULT_POLICY_TIMEOUT_MS
    }

    /// Whether this hook observes at `stage`.
    pub fn fires_at_stage(&self, stage: HookStage) -> bool {
        let phases = if self.phase.is_empty() {
            CORE_HOOK_PHASES
        } else {
            &self.phase
        };
        phases.contains(&stage)
    }

    pub fn resolved_stages(&self) -> Vec<HookStage> {
        ALL_HOOK_STAGES
            .iter()
            .copied()
            .filter(|stage| self.fires_at_stage(*stage))
            .collect()
    }
}

pub fn caller_in_hook_groups(
    caller_group: Option<&str>,
    hook_groups: &[String],
    groups_tree: &std::collections::BTreeMap<String, GroupCfg>,
) -> bool {
    if hook_groups.is_empty() {
        return true;
    }
    let Some(start) = caller_group else {
        return false;
    };
    let mut cursor = Some(start);
    for _ in 0..=groups_tree.len() {
        let Some(name) = cursor else { break };
        if hook_groups.iter().any(|g| g == name) {
            return true;
        }
        cursor = groups_tree.get(name).and_then(|g| g.parent.as_deref());
    }
    false
}

pub const DEFAULT_POLICY_TIMEOUT_MS: u64 = 1;

pub fn default_policy_timeout_ms() -> u64 {
    DEFAULT_POLICY_TIMEOUT_MS
}

/// An output gate's streamed hold-back window when its definition states none: the most one output
/// document may carry (the plane ABI bounds OUTPUT, like CONTENT, to 4 MiB: busbar-plugin-sdk
/// `kinds/plane.rs` OUTPUT), so a window's document can always be handed to its gates.
pub const DEFAULT_OUTPUT_WINDOW_BYTES: u64 = 4 * 1024 * 1024;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/hooks.rs"]
mod default_on_error_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "c")]
#[path = "tests/child_dispatch.rs"]
mod child_dispatch;
