// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLANE KIND'S ANSWER VALIDATORS, which live beside the shapes they judge: one pure `check_<op>` per answer, built from the shared helpers in

use super::{
    PlaneTail, CLAIM_EXACT, CLAIM_PATTERN, INGRESS_ACCEPT_LOOP, INGRESS_DUPLEX_SESSION,
    INGRESS_REQUEST_RESPONSE, INGRESS_RESPONSE_STREAM, INGRESS_SUBSCRIPTION, MAX_METRIC_LANES,
    SHAPE_PIECEWISE, SHAPE_WHOLE, TAIL_FALLBACK, TAIL_HOOKS_GATED, TAIL_PROBES, TAIL_REFUSED_PIECE,
};
use crate::abi::mechanism::call::AbiStr;
use crate::abi::mechanism::check::{bits, code, fault, listed, text, Fault, Rule};
use crate::grammar::{PathSeg, Selector};

/// The most claims, admin routes or listed names one snapshot may carry, and the most admin routes
/// a plane tail may state.
pub const MAX_ROUTES: u64 = 1024;

fn named(s: AbiStr, field: &'static str) -> Result<(), Fault> {
    if s.len == 0 {
        return Err(fault(Rule::Missing, field));
    }
    text(s, field)
}

/// THE PATTERN GRAMMAR, once: the target starts with `/`, and each `/`-separated segment is a
fn pattern_shape(target: &str) -> Result<(), Fault> {
    let bad = || fault(Rule::Contradiction, "claim.pattern");
    let rest = target.strip_prefix('/').ok_or_else(bad)?;
    let (mut placeholders, mut spans) = (0, 0);
    for seg in rest.split('/') {
        match seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            Some(n) if !n.is_empty() && !n.contains(['{', '}']) => {
                placeholders += 1;
                if let Some(name) = n.strip_suffix('+') {
                    if name.is_empty() || name.contains('+') {
                        return Err(bad());
                    }
                    spans += 1;
                }
            }
            None if !seg.is_empty() && !seg.contains(['{', '}']) => {}
            _ => return Err(bad()),
        }
    }
    if placeholders == 0 {
        return Err(fault(Rule::Missing, "claim.pattern"));
    }
    if spans > 1 {
        return Err(fault(Rule::Contradiction, "claim.pattern.spans"));
    }
    Ok(())
}

/// A `CLAIM_RAW_AFFIX` target's two affixes, `(prefix, suffix)`, or `None` when it is not one:
#[must_use]
pub fn raw_affix(target: &str) -> Option<(&str, &str)> {
    let (prefix, suffix) = target.split_once('*')?;
    (prefix.starts_with('/') && !suffix.is_empty() && !suffix.contains('*'))
        .then_some((prefix, suffix))
}

/// Whether the raw path starts with the claim's prefix and ends with its suffix.
/// The comparisons operate on undecoded bytes and may overlap.
#[must_use]
pub fn raw_affix_matches(target: &str, path: &str) -> bool {
    raw_affix(target)
        .is_some_and(|(prefix, suffix)| path.starts_with(prefix) && path.ends_with(suffix))
}

/// A [`CLAIM_PATTERN`] target read as its segment pattern, by the one grammar
pub fn claim_pattern(target: &'static str) -> Result<Vec<PathSeg>, Fault> {
    pattern_shape(target)?;
    Ok(target[1..]
        .split('/')
        .map(|seg| {
            if seg.starts_with('{') && seg.ends_with("+}") {
                PathSeg::Plus
            } else if seg.starts_with('{') {
                PathSeg::Var
            } else {
                PathSeg::Lit(seg)
            }
        })
        .collect())
}

/// THE HOST'S READING OF ONE PLANE CLAIM as the claim grammar's selector: [`CLAIM_EXACT`] is
pub fn claim_selector(
    target: &'static str,
    flags: u32,
    keep: impl FnOnce(Vec<PathSeg>) -> &'static [PathSeg],
) -> Result<Selector, Fault> {
    match (flags & CLAIM_EXACT != 0, flags & CLAIM_PATTERN != 0) {
        (true, true) => Err(fault(Rule::Contradiction, "claim.flags")),
        (true, false) => Ok(Selector::ExactPath(target)),
        (false, true) => Ok(Selector::PathPattern(keep(claim_pattern(target)?))),
        (false, false) => Ok(Selector::PrefixOneLevel(target)),
    }
}

/// The Statement tail, at load: known flags, ingress bits and dispatch shape; at least one ingress
pub fn check_tail(t: &PlaneTail) -> Result<(), Fault> {
    bits(
        u64::from(t.flags),
        u64::from(
            TAIL_FALLBACK
                | TAIL_PROBES
                | TAIL_HOOKS_GATED
                | TAIL_REFUSED_PIECE
                | super::TAIL_AUTHENTICATED_ROUTE,
        ),
        "tail.flags",
    )?;
    let ingress = INGRESS_REQUEST_RESPONSE
        | INGRESS_RESPONSE_STREAM
        | INGRESS_DUPLEX_SESSION
        | INGRESS_SUBSCRIPTION
        | INGRESS_ACCEPT_LOOP;
    bits(u64::from(t.ingress), u64::from(ingress), "tail.ingress")?;
    if t.ingress == 0 {
        return Err(fault(Rule::Missing, "tail.ingress"));
    }
    code(
        u64::from(t.dispatch_shape),
        u64::from(SHAPE_WHOLE),
        u64::from(SHAPE_PIECEWISE),
        "tail.dispatch_shape",
    )?;
    for (s, field) in [
        (t.scope, "tail.scope"),
        (t.label, "tail.label"),
        (t.subject_noun, "tail.subject_noun"),
        (t.admin_noun, "tail.admin_noun"),
        (t.audit_kind, "tail.audit_kind"),
        (t.signing_domain, "tail.signing_domain"),
        (t.signing_kid_prefix, "tail.signing_kid_prefix"),
        (t.cli_help, "tail.cli_help"),
    ] {
        text(s, field)?;
    }
    listed(t.protocols, t.protocols_len, "tail.protocols")?;
    listed(t.scope_kinds, t.scope_kinds_len, "tail.scope_kinds")?;
    listed(t.op_classes, t.op_classes_len, "tail.op_classes")?;
    listed(
        t.billable_classes,
        t.billable_classes_len,
        "tail.billable_classes",
    )?;
    listed(t.route_cost, t.route_cost_len, "tail.route_cost")?;
    listed(t.fee_units, t.fee_units_len, "tail.fee_units")?;
    listed(t.record_kinds, t.record_kinds_len, "tail.record_kinds")?;
    listed(
        t.egress_targets,
        t.egress_targets_len,
        "tail.egress_targets",
    )?;
    listed(t.record_chains, t.record_chains_len, "tail.record_chains")?;
    listed(t.trust_keys, t.trust_keys_len, "tail.trust_keys")?;
    listed(
        t.refusal_statuses,
        t.refusal_statuses_len,
        "tail.refusal_statuses",
    )?;
    listed(t.admin_routes, t.admin_routes_len, "tail.admin_routes")?;
    listed(t.metric_lanes, t.metric_lanes_len, "tail.metric_lanes")?;
    listed(t.class_parents, t.class_parents_len, "tail.class_parents")?;
    listed(
        t.streaming_content_types,
        t.streaming_content_types_len,
        "tail.streaming_content_types",
    )?;
    listed(
        t.record_retentions,
        t.record_retentions_len,
        "tail.record_retentions",
    )?;
    if t.metric_lanes_len > MAX_METRIC_LANES {
        return Err(fault(Rule::OverMax, "tail.metric_lanes"));
    }
    listed(
        t.admin_openapi.ptr,
        t.admin_openapi.len,
        "tail.admin_openapi",
    )?;
    if t.admin_routes_len as u64 > MAX_ROUTES {
        return Err(fault(Rule::OverMax, "tail.admin_routes"));
    }

    if t.caller_credential_refusal.ptr.is_null() {
        text(
            t.caller_credential_refusal,
            "tail.caller_credential_refusal",
        )
    } else {
        named(
            t.caller_credential_refusal,
            "tail.caller_credential_refusal",
        )
    }
}
