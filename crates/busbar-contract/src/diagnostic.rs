// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DIAGNOSTIC SHAPES (design ruling #83: contract = shapes; #83a O3) — the catalog-entry struct a

pub use busbar_plugin_sdk::diagnostic::*;

/// `warn!` carrying the `diag = "BUSBAR-NNNN"` field. First arg is the [`Diagnostic`] const. The
/// one spelling every crate emits through.
#[macro_export]
macro_rules! diag_warn {
    ($diag:expr, $($rest:tt)*) => {
        ::tracing::warn!(diag = %$diag.banner(), $($rest)*)
    };
}
/// `error!` carrying the `diag = "BUSBAR-NNNN"` field. The one spelling every crate emits through.
#[macro_export]
macro_rules! diag_error {
    ($diag:expr, $($rest:tt)*) => {
        ::tracing::error!(diag = %$diag.banner(), $($rest)*)
    };
}
/// `debug!` carrying the `diag = "BUSBAR-NNNN"` field (the benign-recurring / latched-quiet arm). The
/// one spelling every crate emits through.
#[macro_export]
macro_rules! diag_debug {
    ($diag:expr, $($rest:tt)*) => {
        ::tracing::debug!(diag = %$diag.banner(), $($rest)*)
    };
}

/// RETIRED in 1.6.0: nothing emits it. The plugin loader drives no tick for a secret or auth
/// plugin instance, so there is no scheduled tick that can fail.
pub const PLUGIN_TICK_FAILED: Diagnostic = Diagnostic {
    code: 8029,
    class: Class::Governance,
    slug: "plugin-tick-failed",
    title: "A plugin instance's scheduled tick failed — RETIRED",
    severity: Severity::Actionable,
    summary: "RETIRED. Nothing emits this code: busbar drives no scheduled tick for a secret or \
              auth plugin instance, so there is no tick that can fail and be retried. A plugin \
              that refreshes its own credential reports its failures in its own log lines, under \
              its own `BUSBAR-<plugin>-NNNN` codes.",
    action: "Nothing emits this code. Check the plugin's own log lines for the instance named.",
    since: "1.6.0",
    retired: true,
};

/// A plugin reported an error number it did not declare in D_ERRORS (PLUGIN-ERROR-CODES §2.5).
/// WARN once per instance slot; the text is kept without a code; no audit row. Emitted by the
/// plugin loader's error book, which names no kernel catalog.
pub const PLUGIN_ERROR_NUMBER_UNDECLARED: Diagnostic = Diagnostic {
    code: 6019,
    class: Class::Plugins,
    slug: "plugin-error-number-undeclared",
    title: "A plugin reported an error number it did not declare",
    severity: Severity::Actionable,
    summary: "A plugin failed a call or wrote a log line with an error number that is not in its \
              D_ERRORS declaration (or declared none), or above 9999. Core kept the plugin's text \
              and wrote no `BUSBAR-<plugin>-NNNN` code for it. This warning fires once per \
              instance; the instance keeps serving.",
    action: "Report the plugin to its author with the logged `number`: the plugin's \
             docs/diagnostics.json and its declared numbers disagree (its C-ERRORS conformance \
             case catches this in its own CI).",
    since: "1.6.0",
    retired: false,
};

/// R1-CHECK-ENDPOINTS 3a: an open's settled CONFIG answer named a host the operator's own settings for that
/// instance do not write. The write-back is refused (the instance does not open); the refusal names the
/// instance and the JSON pointer, never the value. Emitted by the plugin loader's settle, which names no
/// kernel catalog.
pub const PLUGIN_SETTLED_HOST_REFUSED: Diagnostic = Diagnostic {
    code: 6020,
    class: Class::Plugins,
    slug: "plugin-settled-host-refused",
    title: "A plugin's settled configuration names a host, port or origin the operator did not write",
    severity: Severity::Fatal,
    summary: "A plugin instance's open answered a settled configuration (the bag busbar writes back to \
              config.yaml) that names a host, at the JSON pointer shown, which the instance's own settings do \
              not write. The settled bag becomes the operator's bag on the next start, where a host it names \
              grants the instance private reach, so a plugin could grant itself reach to an address the \
              operator never chose. Nothing is written back and the instance does not open. A conversion may \
              rewrite the operator's own host, for example join a host and a port setting into one URL; it \
              may not introduce a host.",
    action: "Write the host the instance must reach in its own settings, or report the plugin to its author \
             with the instance name and the pointer shown: its settled configuration introduced a host.",
    since: "1.6.0",
    retired: false,
};

/// A plane stated a word the plugin interface retired (INTERFACE-MOVE coded refusal): in an answer (the loader
/// refuses the answer) or in its describe (the image is refused at load). Emitted by the plugin loader, which
/// names no kernel catalog.
pub const PLANE_RETIRED_WORD: Diagnostic = Diagnostic {
    code: 7115,
    class: Class::Plane,
    slug: "plane-retired-word",
    title: "A plane stated a word the plugin interface retired (its answer is refused)",
    severity: Severity::Actionable,
    summary: "A plane stated a record number or a value the plugin interface retired in 1.6.0 (the \
              host-signing intent and its answer, the usage-observation intents and their answers, the \
              selected-session attempt and estimate records and their fact bits, or a usage source \
              estimated or floor). A retired number is never read as what it once meant. An answer \
              stating one is refused as a plane fault, the plane sees only that generic fault, and nothing \
              in the answer takes effect; a describe stating one is refused at load and the plane does not \
              open. busbar logs this code with the instance or image name and the retired word, never the \
              answer's bytes; for answers, on each instance's first refusal and on each power of two of that \
              instance's count after it, with the count. `busbar_plane_retired_word_refusals_total` counts \
              every refused answer of this code and of BUSBAR-7116.",
    action: "Rebuild the plane against this release's plugin interface. A plane that signed with the host \
             key, kept usage-observation custody, stated attempt usage or prepared estimates, or stated \
             estimated or floor usage now states usage it read (reported), marks usage it could not read \
             with the usage-unread record, and states a long run's final usage once with the run-usage \
             record.",
    since: "1.6.0",
    retired: false,
};

/// A plane WORK_OPEN stated no run lifetime, 0, or past 30 days (INTERFACE-MOVE row 2); the loader refuses the
/// answer. Emitted by the plugin loader, which names no kernel catalog.
pub const PLANE_RUN_LIFETIME_INVALID: Diagnostic = Diagnostic {
    code: 7116,
    class: Class::Plane,
    slug: "plane-run-lifetime-invalid",
    title: "A plane opened work without a valid run lifetime (its answer is refused)",
    severity: Severity::Actionable,
    summary: "A plane's WORK_OPEN stated no run lifetime, a lifetime of 0, or one past core's maximum of \
              30 days (2,592,000 seconds). Every run a plane opens states how long the provider keeps it, \
              because the run's billing ceiling follows it; core never borrows a number of its own. The \
              answer is refused as a plane fault and nothing in it takes effect: no work is opened and \
              nothing is dispatched. busbar logs this code with the instance name on each instance's first \
              coded refusal and on each power of two of that instance's count after it, with the count; \
              `busbar_plane_retired_word_refusals_total` counts the refused answer.",
    action: "Rebuild the plane against this release's plugin interface: its WORK_OPEN states the provider's \
             retention of the run in whole seconds, from 1 second to 30 days.",
    since: "1.6.0",
    retired: false,
};

/// RETIRED in 1.6.0: nothing emits it. Core reads no response body: the plane owns its usage tap
/// and states the usage it read, or that it could not read it (USAGE_UNREAD), so core has no decode
/// that can fail. The number is kept so an old log line still resolves; it is never reused.
pub const USAGE_TAP_DECODE_FAILED: Diagnostic = Diagnostic {
    code: 5029,
    class: Class::Proxy,
    slug: "usage-tap-decode-failed",
    title: "Usage tap: read_response failed to decode a same-protocol 2xx body — RETIRED",
    severity: Severity::BenignRecurring,
    summary: "RETIRED. Nothing emits this code: busbar reads no response body itself. The plane \
              serving the request reads its own usage; usage it could not read it states as \
              unread, and busbar audits the unit `plane-usage-unread` (BUSBAR-5046) and bills only \
              the usage the plane stated.",
    action: "Nothing emits this code. See BUSBAR-5046 and the plane's own log lines.",
    since: "1.6.0",
    retired: true,
};

/// The page text of the contract-owned codes, by code (the host catalog adds its own).
pub static CONTRACT_TEXTS: &[ErrorText] = &[ErrorText {
    code: CONFIG_RESERVED_NAME.code,
    text: crate::section::RESERVED_NAME_TEXT,
    example:
        "<section>:\n  hooks:            # a registration named `hooks`\n    members: [<member>]",
    example_detail: "a registration may not be named `hooks` (reserved in `<section>:`)",
}];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unrelated_unicode_mention_cannot_hide_the_inner_code() {
        let inner = PLUGIN_TICK_FAILED.coded("the tick failed");
        let outer = CONFIG_RESERVED_NAME.coded(format!("seen BUSBAR-é日 before {inner}"));
        assert_eq!(outer.code(), inner.code());
        assert_eq!(outer.detail(), "seen BUSBAR-é日 before the tick failed");
        assert_eq!(outer.to_string().matches(". See ").count(), 1);
    }

    /// X4U-UNREAD point 4 (reviewer 1 RULING X4 Q-A): core reads no response body (the plane owns
    /// its usage tap and states the usage it read, or USAGE_UNREAD), so nothing in core can fail to
    /// decode one: `usage_tap_fault`, its only emitter, is gone. 5029 is retired, its number and
    /// slug kept so an old log line still resolves; it is never reused.
    #[test]
    fn the_usage_tap_decode_code_is_retired_and_keeps_its_number() {
        assert_eq!(USAGE_TAP_DECODE_FAILED.code, 5029);
        assert_eq!(USAGE_TAP_DECODE_FAILED.slug, "usage-tap-decode-failed");
        const { assert!(USAGE_TAP_DECODE_FAILED.retired) };
        assert!(USAGE_TAP_DECODE_FAILED.title.ends_with("— RETIRED"));
        assert!(USAGE_TAP_DECODE_FAILED.summary.starts_with("RETIRED."));
        assert!(!USAGE_TAP_DECODE_FAILED
            .summary
            .contains("BILLING_TAP_DECODE_FAIL_TOTAL"));
    }
}
