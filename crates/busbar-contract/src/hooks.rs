// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The HOOK contract: the request view a hook reads and the answer shapes it writes

/// A read-only, cheaply-constructed projection of the request for routing choices. Built ONCE per
/// request from the NORMALIZED IR — the same representation the request that goes upstream is built
/// from — BEFORE the failover loop, and ONLY for non-default pools. Borrows where possible; owns
/// only small derived scalars. A policy never touches the mutable IR or engine state.
#[derive(Debug, Clone)]
pub struct RoutingRequest<'a> {
    /// This request's correlation id — a single `u64` stamped once at ingress (busbar core's
    /// `RequestCtx::request_id`), unique-per-process-lifetime and Copy-cheap (no UUID/String). Lets
    /// a hook (or a log line reading the same id off busbar's tracing span) join THIS routing
    /// decision to the request's eventual OUTCOME on the completion-tap notification, which carries
    /// the identical value for the same request.
    pub request_id: u64,
    pub pool: &'a str,
    pub ingress_protocol: &'a str,
    /// The model the caller asked for (may be a pool name or a member model), if any. RESERVED for
    /// the gate/rewrite hook projections — the shared webhook/socket wire omits it today, so it has
    /// no reader yet.
    pub requested_model: Option<&'a str>,
    pub message_count: usize,
    /// Number of function definitions on the request. RESERVED for the hook seam (no reader yet).
    pub tool_count: usize,
    pub has_tools: bool,
    /// Sum of all text-block chars across system + messages. A v1 SIZE signal (NOT a token count).
    pub total_chars: usize,
    /// System-prompt text chars only. RESERVED for the hook seam (no reader yet).
    pub system_chars: usize,
    pub max_tokens: Option<u32>,
    pub stream: bool,
    /// The request's prompt content — `Some` ONLY when the hook was granted `prompt: ro` or `rw`
    /// (default `no`). The default projection is shape-only; this is the operator-granted exception
    /// that lets a trusted hook screen content (PII, guardrails, audit) or rewrite it (`rw`). Borrows
    /// from the parsed body where it can (bare-string content); only block-array flattening
    /// allocates, and that cost is paid only behind the grant.
    pub prompt: Option<PromptProjection<'a>>,
    /// Caller identity — `Some` ONLY when the hook was granted `user: ro` (default `no`). Carries the
    /// governance virtual-key `id`/`name` and the body's end-user field. NEVER the caller's
    /// secret/token, regardless of configuration.
    pub identity: Option<CallerIdentity>,
    /// The declared-signal bag: request-phase [`crate::Signal`] entries a
    /// consumer explicitly declared (see `busbar::hooks::RequestedSignals`), computed ONLY when
    /// declared — EMPTY (never allocated past the inline `SmallVec` capacity) on the default path,
    /// where the wire's `#[serde(flatten)]` renders it as zero additional keys. ADDITIVE: every
    /// existing typed field above is unchanged; a consumer that reads only them sees the identical
    /// projection it always has.
    pub signals: crate::SignalBag,
    /// The request's session, opaque octets the plane named (the memory ABI's
    /// [`RequestView::session`](crate::abi::hook::RequestView::session)); `None` = no session.
    /// Never on the 1.5.5 JSON wire ([`crate::hook_wire::build`] does not read it): only the memory
    /// ABI's view carries it.
    pub session: Option<&'a [u8]>,
}

/// The prompt content projection (the hook's `prompt: ro|rw` grant), read from the normalized IR.
///
/// Text only: every content block that carries screenable text is flattened, including reasoning
/// text, function-call arguments and function-result content. Content busbar cannot read (provider-encrypted
/// reasoning, in any of the wire shapes that carry it) is replaced by a fixed non-content marker
/// rather than shown or silently dropped — the correct read of that marker is *"there is content
/// here I cannot screen"*, never *"this turn is empty"* and never *"this is genuine ciphertext"*.
/// Structurally text-less blocks (images) contribute no text, but their message entries remain —
/// with empty text — so a screening hook never sees fewer turns than the provider does.
///
/// # ALIGNMENT: entries are the wire turns, as 1.5.5 showed them
///
/// The projection is built from the normalized request, but each in-band system turn that
/// normalization folded into the system slot is put back at its wire position, under the role it was
/// written in. So `message_count` equals the wire array's length, and `system` is only the dialect's
/// own system field. A `prompt: rw` hook's reply replaces the whole turn array, so a view that moved
/// an in-band system turn into `system` would delete the operator's system prompt upstream.
///
/// `Cow`: a single-block turn borrows straight from the normalized request (the common case, zero
/// copies); only a multi-block turn allocates a joined string.
#[derive(Clone)]
pub struct PromptProjection<'a> {
    /// The system prompt's text, flattened (bare string, or text blocks concatenated).
    pub system: Option<std::borrow::Cow<'a, str>>,
    /// Every message as `(role, flattened text)`, in request order.
    pub messages: Vec<(std::borrow::Cow<'a, str>, std::borrow::Cow<'a, str>)>,
}

/// Debug REDACTS the content: this struct exists precisely because the operator opted prompt text
impl std::fmt::Debug for PromptProjection<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PromptProjection")
            .field(
                "system_chars",
                &self.system.as_deref().map(|s| s.chars().count()),
            )
            .field("message_count", &self.messages.len())
            .finish_non_exhaustive()
    }
}

/// The caller identity projection (the hook's `user: ro` grant). By construction this can never
/// carry a secret: the governance lookup resolves the token to its key record and only the record's
/// `id`/`name` are projected.
#[derive(Clone)]
pub struct CallerIdentity {
    /// Governance virtual-key id (stable handle), if the caller authenticated with a virtual key.
    pub key_id: Option<String>,
    /// Governance virtual-key display name.
    pub key_name: Option<String>,
    /// The request body's end-user identifier, in whatever field name the calling protocol uses
    /// for it, if the caller supplied one.
    pub user: Option<String>,
}

/// Debug shows the operator-facing key labels but REDACTS the end-user identifier — it is caller
impl std::fmt::Debug for CallerIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallerIdentity")
            .field("key_id", &self.key_id)
            .field("key_name", &self.key_name)
            .field("user", &self.user.as_deref().map(|_| "<redacted>"))
            .finish()
    }
}

/// One routable member, with the metadata + live signals a policy ranks on. Projected from the
/// engine's lane table + the pool member config + the store. `idx` is the stable handle the
/// failover loop already speaks.
#[derive(Debug, Clone)]
pub struct Candidate<'a> {
    /// Index into the engine's lane table — the failover loop's lingua franca.
    pub idx: usize,
    pub model: &'a str,
    /// Upstream provider name. Projected to the hook wire so a hook can implement a
    /// provider-preference strategy.
    pub provider: &'a str,
    /// The configured SWRR weight. Projected to the hook wire so an external hook can implement a
    /// weighted-variant strategy (the signal the built-in `weighted` floor uses).
    pub weight: u32,
    /// Member context-window ceiling. Projected to the hook wire so a hook can route by context-fit.
    pub context_max: Option<usize>,

    pub tier: Option<&'a str>,
    pub cost_per_mtok: Option<f64>,
    /// Free-form operator tags. Projected to the hook wire (omitted when empty).
    pub tags: &'a [String],

    /// Rolling EWMA of recent end-to-end latency for this lane, in milliseconds. `None` until the
    /// lane has served at least one request.
    pub latency_ms: Option<f64>,
    /// Currently-available concurrency permits on this lane's semaphore (free slots), for a hook
    /// that ranks by load.
    pub available_concurrency: usize,
    /// Per-lane lifetime request budget remaining (`None` = unlimited); cheap (read from the
    /// store).
    pub budget_remaining: Option<i64>,
    /// Rate-limit HEADROOM as a fraction in `[0.0, 1.0]`: how much of the request's governance
    /// rate budget (the tighter of the caller key's RPM / TPM limit) is still available this window —
    /// `1.0` is fully-unused, `0.0` is at the cap. `None` when no rate limit applies (governance
    /// disabled, or the key has neither RPM nor TPM set). Rate limits are per-KEY in busbar today,
    /// so this value is currently the same across a request's candidates, but the field is
    /// per-candidate so a future per-lane rate signal drops in without a contract change.
    pub rate_headroom: Option<f64>,
    /// The declared-signal bag: candidate-phase [`crate::Signal`] entries a
    /// consumer explicitly declared (e.g. `CandidateBreakerState`/`CandidateErrorRate`), computed
    /// ONLY when declared. See [`RoutingRequest::signals`] for the full contract; identical here.
    pub signals: crate::SignalBag,
}

/// One bucket of the request's BUDGET-CHAIN state, exposed read-only into the pre-forward routing
/// seam so a policy can be budget-aware (e.g. downshift to a cheaper model/tier as a bucket nears
/// its cap). Busbar builds only this READ surface - routing POLICY lives in the hook, never in
/// core. All figures are ABSTRACT cost units in MICRO-units (1e-6), derived at the moment of the
/// projection from the token ledger x the operator's current rate card (never stored, no currency).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BudgetBucketState {
    /// The bucket id: the key's own id (innermost bucket) or `group:<name>@<window>[#<pool>]`
    /// for an ancestor group's budget-window bucket.
    pub bucket_id: String,
    /// The budget-group name for a group bucket; `None` for the key's own bucket.
    pub budget_group: Option<String>,
    /// The bucket's pool scope: `Some(pool)` for a pool-qualified limit's bucket (it accounts
    /// only that pool's traffic); `None` for a group-wide bucket. Additive - absent on the wire
    /// from older busbars reads as `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /// The bucket's spend so far this window, derived at the CURRENT rate card.
    pub spend_micros_at_current_rate: i64,
    /// Micro-units remaining under the bucket's cap (`None` = uncapped bucket).
    pub remaining_micros: Option<i64>,
    /// Epoch start of the bucket's current budget window.
    pub window_start: u64,
    /// This bucket's own window kind: `minute` | `hour` | `day` | `month` | `total` (nouns).
    pub budget_period: String,
    /// For the state of a budget of a UNIT (`{ budget: N, of: <unit> }`): the unit's name, as the
    /// plane that ledgers it declared it. `None` on a money row. Additive: absent on the wire reads
    /// as `None`, and a money row serializes without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// For the state of a budget of a unit: the unit's count used so far this window, exact
    /// decimal. `None` on a money row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<crate::count::Count>,
    /// For the state of a budget of a unit: the count of the unit remaining under the budget's
    /// cap this window, exact decimal, never below zero. `None` on a money row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining: Option<crate::count::Count>,
}

/// Read-only context a policy may consult beyond the request + candidates themselves.
#[derive(Debug, Clone)]
pub struct RoutingContext<'a> {
    pub pool: &'a str,
    /// Per-KEY governance budget remaining for this request, when known/plumbed. `None` when
    /// governance is disabled or per-key budget is not visible at the seam (v1 default).
    pub budget_remaining: Option<i64>,
    /// The request's BUDGET-CHAIN state: the caller key's bucket plus every ancestor budget group,
    /// innermost first (see [`BudgetBucketState`]). Empty when governance is disabled or no key
    /// resolved. The budget-aware-routing read seam: a policy may downshift on it; busbar itself
    /// never routes on budget.
    pub budget: &'a [BudgetBucketState],
}

/// The decision: an ordered preference, or an explicit abstention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutingDecision {
    /// Ranked preference, most-preferred first. Entries are candidate `idx` values. The list MAY be
    /// a subset (a policy can drop a candidate); any omitted candidate is treated as LOWEST priority,
    /// NOT excluded — the failover loop can still reach it after the ranked ones are exhausted, so a
    /// broken policy never strands a healthy lane. Duplicates and unknown idxs are ignored.
    Prefer(Vec<usize>),
    /// Prefer this unordered set, then fall back to all other eligible candidates. The ordinary
    /// an ordering hook or weighted policy still selects within each group. Existing session affinity
    /// keeps precedence, so this does not migrate a pinned session.
    Prioritize(Vec<usize>),
    /// "No preference" — fall back to the pool's default (weighted/SWRR). Identical to the policy not
    /// being configured. A timeout / error / malformed response is coerced to this (per `on_error`).
    Abstain,
    /// REJECT the request: no upstream is dispatched and the caller receives a dialect-native error.
    /// The verb that makes content-seeing hooks (`prompt: ro`/`rw`) useful — a PII screen or
    /// guardrail can stop a request before it leaves the network. The engine's transports produce
    /// this only via their fail-closed normalizer (status clamped to 4xx, message sanitized), and
    /// the forward seam RE-CLAMPS the status regardless — so no policy impl, shipped or future, can
    /// mint a 5xx, a success, or a header-injecting message through this path.
    Reject { status: u16, message: String },
    /// RESTRICT the candidate set to members carrying ANY of these `tags` — a compliance gate ("only
    /// BAA-covered lanes"). Unlike `Prefer` (deprioritize-not-exclude), restrict EXCLUDES every
    /// non-matching member from the failover set entirely and persists across hops. An empty
    /// intersection is the gate's `on_empty` (default fail-closed reject), never allow-all.
    Restrict { tags_any: Vec<String> },
}

impl RoutingDecision {
    /// Normalize a raw ranked list into a clean `Prefer`/`Abstain`: drop unknown idxs (not in
    pub fn from_ranked(
        raw: impl IntoIterator<Item = usize>,
        valid: &std::collections::HashSet<usize>,
    ) -> RoutingDecision {
        let mut seen = std::collections::HashSet::new();
        let mut order = Vec::new();
        for idx in raw {
            if valid.contains(&idx) && seen.insert(idx) {
                order.push(idx);
            }
        }
        if order.is_empty() {
            RoutingDecision::Abstain
        } else {
            RoutingDecision::Prefer(order)
        }
    }
}

/// A parsed, validated `rewrite` reply: the replacement message body and any injected function definitions. Both are
/// opaque dialect-agnostic JSON arrays busbar re-renders per target protocol. FAIL-CLOSED —
/// the engine's parser returns `None` for a malformed rewrite so the caller proceeds with the
/// ORIGINAL body, never a corrupted one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteReply {
    pub messages: Vec<serde_json::Value>,
    pub tools: Vec<serde_json::Value>,
}
