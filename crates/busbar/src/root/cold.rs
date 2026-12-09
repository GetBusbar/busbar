// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD MODULE (LINT-RULES LR-167): the cold code the request-path modules beside it need,
//! called out of line: refusal text, spelled only when a request or a unit is refused. Every fn is
//! `#[cold]`; none holds a loop or sweeps request data.

/// `plane_node`: the native journal refused a held flush.
#[cold]
pub(crate) fn native_journal_refused(error: &dyn std::fmt::Debug) -> String {
    format!("native journal: {error:?}")
}

/// `plane_node`: a unit's terminal audit could not be confirmed durable.
#[cold]
pub(crate) fn terminal_audit_unconfirmed(error: &dyn std::fmt::Debug) -> String {
    format!("terminal audit is unconfirmed: {error:?}")
}

/// Staging refused the terminal original, so no confirmation can authorize success.
#[cold]
pub(crate) fn terminal_audit_stage_failed(error: &dyn std::fmt::Debug) -> String {
    metrics::counter!(busbar_kernel::snapshot::AUDIT_STAGE_FAILURES_TOTAL).increment(1);
    busbar_kernel::diagnostics::diag_error!(
        busbar_kernel::diagnostics::TERMINAL_AUDIT_STAGE_FAILED,
        "terminal audit staging failed; the request cannot report success"
    );
    terminal_audit_unconfirmed(error)
}

/// BUSBAR-8034 (M10 SW-A4): a money step at unit `unit`'s end, made at `site`, answered `error`:
/// its money was not carried and the step is retried. One `busbar_money_results_refused_total{site}`
/// per refusal; the warning naming the site and the unit only when `first` (once per unit and site).
#[cold]
pub(crate) fn money_result_refused(
    site: &'static str,
    unit: u64,
    first: bool,
    error: &dyn std::fmt::Debug,
) {
    metrics::counter!(busbar_kernel::snapshot::MONEY_RESULTS_REFUSED_TOTAL, "site" => site)
        .increment(1);
    if !first {
        return;
    }
    busbar_kernel::diagnostics::diag_warn!(
        busbar_kernel::diagnostics::MONEY_RESULT_REFUSED,
        site,
        unit,
        error = ?error,
        "money step refused at a unit's end; its money was not carried and it is retried"
    );
}

/// `auth_bindings`: the planned config's `plugins:` block does not read as the current block, so
/// the operator credential cannot be judged from it.
#[cold]
pub(crate) fn upgraded_plugins_unreadable(e: &busbar_contract::yaml::Error) -> String {
    format!("the upgraded `plugins:` block does not read: {e}")
}

/// `adapters`: a lifetime budget names a destination that is no route of this generation.
#[cold]
pub(crate) fn budget_names_no_route(destination: busbar_kernel_breaker::DestinationId) -> String {
    format!("a lifetime budget names {destination:?}, no route of this generation")
}

/// `adapters`: two destinations of one route, whose breaker health would merge.
#[cold]
pub(crate) fn route_stated_twice(destination: busbar_kernel_breaker::DestinationId) -> String {
    format!("two destinations of one route ({destination:?}): their breaker health would merge")
}

/// `adapters`: one destination stated for two routes.
#[cold]
pub(crate) fn destination_names_two_routes(
    destination: busbar_kernel_breaker::DestinationId,
) -> String {
    format!("destination {destination:?} names two routes")
}

/// `native_nests`: the audit resource of a refused ordinary child: its parent unit, the plane
/// instance that asked (the parent's own) and the one whose route it selected.
#[cold]
pub(crate) fn nest_refused_resource(
    parent: &dyn std::fmt::Display,
    asking: &dyn std::fmt::Display,
    instance: &dyn std::fmt::Display,
    why: &dyn std::fmt::Display,
) -> String {
    format!("unit:{parent} asking:{asking} instance:{instance} reason:{why}")
}

/// `native_nests`: the audit resource of a constrained child.
#[cold]
pub(crate) fn nest_child_resource(
    parent: &dyn std::fmt::Display,
    hook: &str,
    revision: &dyn std::fmt::Display,
) -> String {
    format!("unit:{parent} hook:{hook} grant_revision:{revision}")
}

/// `door_steps`: one refusal text, as the list a rules check returns.
#[cold]
pub(crate) fn one_error(error: String) -> Vec<String> {
    vec![error]
}

#[cfg(test)]
mod stage_failed_tests {
    /// BUSBAR-2051: a terminal audit original the journal cannot stage logs one ERROR diagnostic
    /// and answers the unconfirmed text, so the request cannot report success.
    #[test]
    fn a_terminal_audit_original_that_cannot_be_staged_logs_busbar_2051() {
        let (guard, captured) = crate::root::test_plugins::capture_logs();
        let answered = super::terminal_audit_stage_failed(&"the journal refused the stage");
        drop(guard);
        assert!(
            answered.starts_with("terminal audit is unconfirmed:"),
            "{answered}"
        );
        let logged = crate::root::test_plugins::captured_text(&captured);
        assert_eq!(
            logged.matches("BUSBAR-2051").count(),
            1,
            "exactly one BUSBAR-2051 line: {logged}"
        );
        assert!(logged.contains("ERROR"), "{logged}");
    }
}
