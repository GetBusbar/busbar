// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The HOOK contract's host-side answer shapes and grant projections. The request view a hook reads
//! is the hook ABI's ([`crate::abi::hook`]): member, provider-library entry, tags, cost per declared
//! class and the plane's own content document. Core defines no request shape of its own here.

/// The prompt content projection (the hook's `prompt: ro|rw` grant), read from the normalized IR.
///
/// RETIRING (ARCH-E13): core reads no message shape; the native view carries the plane's own
/// content document (`CONTENT`, typed by `S_CONTENT_TYPE`). Kept only for the contract's
/// redaction test until that test moves to the content document; nothing builds it.
///
/// Text only: every content block that carries screenable text is flattened, including reasoning
/// text, tool-call arguments and tool-result content. Content busbar cannot read (provider-encrypted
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

/// The decision: an ordered preference, or an explicit abstention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoutingDecision {
    /// Ranked preference, most-preferred first. Entries are candidate `idx` values. The list MAY be
    /// a subset (a policy can drop a candidate); any omitted candidate is treated as LOWEST priority,
    /// NOT excluded — the failover loop can still reach it after the ranked ones are exhausted, so a
    /// broken policy never strands a healthy lane. Duplicates and unknown idxs are ignored.
    Prefer(Vec<usize>),
    /// Prefer this unordered set, then fall back to all other eligible candidates. The ordinary
    /// ranking or weighted policy still selects within each group. Existing session affinity
    /// keeps precedence, so this does not migrate a pinned session.
    Prioritize(Vec<usize>),
    /// "No preference" — fall back to the member group's default (weighted/SWRR). Identical to the policy not
    /// being configured. A timeout / error / malformed response is coerced to this (per `on_error`).
    Abstain,
    /// REJECT the request: no upstream is dispatched and the caller receives the plane's refusal.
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
