// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DIAGNOSTIC SHAPES (design ruling #83: contract = shapes; #83a O3) — the catalog-entry struct a

use std::fmt;

/// The class of a diagnostic — the thousands digit of its code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// 1000 — durable audit floor, single-writer detach, store-outage backfill.
    Durability,
    /// 2000 — audit chain verification, tamper evidence, snapshot restore.
    Audit,
    /// 3000 — config.yaml parse/validate/schema, providers file, overrides.
    Config,
    /// 4000 — tokens, the authorization server, egress auth, trust, request-signing credentials.
    Auth,
    /// 5000 — upstream, egress gate, SSRF guard, breaker, availability, handlers.
    Proxy,
    /// 6000 — loader, ABI floor, signature/trust, plugin_routes, hooks.
    Plugins,
    /// 7000 — the planes, export, ir, proto, plane store.
    Plane,
    /// 8000 — holds, quotas, metering, appbuild, governance state.
    Governance,
    /// 9000 — startup, tls, telemetry, eventstream, preflight, the allocator.
    Boot,
}

impl Class {
    /// The thousands multiplier: `Durability` → 1, `Boot` → 9. The code's `code / 1000`.
    pub const fn ordinal(self) -> u16 {
        match self {
            Class::Durability => 1,
            Class::Audit => 2,
            Class::Config => 3,
            Class::Auth => 4,
            Class::Proxy => 5,
            Class::Plugins => 6,
            Class::Plane => 7,
            Class::Governance => 8,
            Class::Boot => 9,
        }
    }

    /// Human title for the class, used as the section heading in the generated docs page.
    pub const fn title(self) -> &'static str {
        match self {
            Class::Durability => "Durability & write-through",
            Class::Audit => "Audit chain",
            Class::Config => "Config",
            Class::Auth => "Auth & identity",
            Class::Proxy => "Proxy & routing",
            Class::Plugins => "Plugins",
            Class::Plane => "Plane protocols",
            Class::Governance => "Governance & cost",
            Class::Boot => "Boot & lifecycle",
        }
    }

    /// Every class, in code order — the iteration order for the generated docs.
    pub const ALL: [Class; 9] = [
        Class::Durability,
        Class::Audit,
        Class::Config,
        Class::Auth,
        Class::Proxy,
        Class::Plugins,
        Class::Plane,
        Class::Governance,
        Class::Boot,
    ];
}

/// How severe a diagnostic is — this decides the log level the emitting site uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// Expected, self-healing, may fire per request/tick. `debug!` or a `warn!`-once latch.
    BenignRecurring,
    /// An operator can and should act (misconfig, outage, refusal). `warn!` or `error!`.
    Actionable,
    /// Boot refuses / the process exits. `error!` then exit.
    Fatal,
}

impl Severity {
    /// Stable lowercase token for the machine (`diagnostics.json`) form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::BenignRecurring => "benign_recurring",
            Severity::Actionable => "actionable",
            Severity::Fatal => "fatal",
        }
    }
}

/// One catalog entry. Constructed as a `const` per code; all are gathered into the catalog
/// registry.
#[derive(Debug, Clone, Copy)]
pub struct Diagnostic {
    /// The numeric code, e.g. `1001`. Rendered as `BUSBAR-1001`.
    pub code: u16,
    /// The class this code belongs to; `class.ordinal()` must equal `code / 1000`.
    pub class: Class,
    /// Stable kebab-case anchor: the docs URL fragment and a rename-proof identity. Never changes.
    pub slug: &'static str,
    /// Short human title.
    pub title: &'static str,
    /// Intended severity → the log level the emitting site uses.
    pub severity: Severity,
    /// One to three sentences: what the condition means.
    pub summary: &'static str,
    /// What an operator should do, or `"None — self-heals."` for benign-recurring.
    pub action: &'static str,
    /// The version the code was introduced in.
    pub since: &'static str,
    /// A retired code: kept for historical log resolution, no longer emitted.
    pub retired: bool,
}

impl Diagnostic {
    /// The `BUSBAR-NNNN` banner, zero-allocation (a [`fmt::Display`] wrapper over the code).
    pub const fn banner(&self) -> Banner {
        Banner(self.code)
    }
}

/// `Display`s as `BUSBAR-0001`. Used as the `diag` field on every emitted line.
#[derive(Debug, Clone, Copy)]
pub struct Banner(pub u16);

impl fmt::Display for Banner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BUSBAR-{:04}", self.0)
    }
}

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

/// THE ONE DOCS URL BASE for operator error pages (owner decision 2026-11-12). It carries the
/// release's major.minor, so a message printed by 1.6 links the 1.6 page even after 1.7 ships.
/// Every docs link a code renders is this base followed by the code's [`Banner`]; nothing else
/// spells the host, the path or the version.
pub const ERROR_DOCS_BASE: &str = "https://getbusbar.com/docs/1.6/errors/";

/// `Display`s as the code's docs page, e.g. `https://getbusbar.com/docs/1.6/errors/BUSBAR-3101`.
/// Zero-allocation; built only from [`ERROR_DOCS_BASE`] and the code.
#[derive(Debug, Clone, Copy)]
pub struct DocsUrl(pub u16);

impl fmt::Display for DocsUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{ERROR_DOCS_BASE}{}", Banner(self.0))
    }
}

impl Diagnostic {
    /// An operator-facing message under this code: `BUSBAR-NNNN: <detail>. See <docs url>`.
    /// Error paths only — this is the one allocation a refusal makes, and no success path builds
    /// one. Prefer the typed constructor the catalog generates for a code that has a `text`
    /// template; this is the primitive those constructors call.
    #[cold]
    #[must_use]
    pub fn coded(&self, detail: impl fmt::Display) -> Coded {
        let mut detail = detail.to_string();
        // A one-line detail that already carries a coded message (a serde error wrapping a coded
        // refusal, a family wrapper around a coded cause) reports THAT code: the most specific one
        // wins, stays first, and keeps one link, last. A multi-line detail is a list whose items
        // keep their own codes; it is left as written.
        let inner = if detail.contains('\n') {
            None
        } else {
            take_inner_code(&mut detail)
        };
        let code = inner.unwrap_or(self.code);
        // The message ends `. See <link>`: a detail's own final period would double it.
        if !detail.contains('\n') && detail.ends_with('.') {
            detail.pop();
        }
        Coded { code, detail }
    }
}

/// If `detail` holds a coded message (`BUSBAR-NNNN: ... . See <base>BUSBAR-NNNN`), strip its
/// code prefix and its link in place and return its code. Only [`Coded`]'s own rendering matches:
/// a prose mention of a code without its link is left alone.
fn take_inner_code(detail: &mut String) -> Option<u16> {
    let mut from = 0;
    while let Some(at) = detail[from..].find("BUSBAR-").map(|i| i + from) {
        from = at + 7;
        let Some(digits) = detail.get(from..from + 4) else {
            continue;
        };
        let code: Option<u16> = digits
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| digits.parse().ok())
            .flatten();
        if let Some(code) = code.filter(|_| detail[at + 11..].starts_with(": ")) {
            let link = format!(". See {}", DocsUrl(code));
            if let Some(l) = detail[at..].find(&link).map(|i| i + at) {
                detail.replace_range(l..l + link.len(), "");
                detail.replace_range(at..at + 13, "");
                return Some(code);
            }
        }
    }
    None
}

/// One operator-facing message: a catalog code, the specific text, and the code's docs link.
/// `Display`s as `BUSBAR-NNNN: <detail>. See https://getbusbar.com/docs/<major.minor>/errors/BUSBAR-NNNN`:
/// the code first, the link last. Built only through [`Diagnostic::coded`] (and the typed
/// constructors over it), so the shape is written once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coded {
    code: u16,
    detail: String,
}

impl Coded {
    /// The numeric catalog code this message reports.
    #[must_use]
    pub const fn code(&self) -> u16 {
        self.code
    }

    /// The specific text, without the code or the link.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for Coded {
    /// One line: `BUSBAR-NNNN: <detail>. See <link>`. A multi-line detail is a head and a list
    /// (`config errors:` then `  - <item>` lines, each item carrying its own code): the head line
    /// takes the code and the link, its trailing `:` or `.` dropped, and the rest follows unchanged.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (head, rest) = match self.detail.split_once('\n') {
            Some((head, rest)) => (head.trim_end_matches([':', '.']), Some(rest)),
            None => (self.detail.as_str(), None),
        };
        write!(
            f,
            "{}: {head}. See {}",
            Banner(self.code),
            DocsUrl(self.code)
        )?;
        match rest {
            Some(rest) => write!(f, "\n{rest}"),
            None => Ok(()),
        }
    }
}

impl From<Coded> for String {
    fn from(c: Coded) -> String {
        c.to_string()
    }
}

/// The message template and worked example a code's docs page shows, beside its catalog row. The
/// row (title, summary = cause, action = fix, since, retired) is the [`Diagnostic`]; this is the
/// rest of the page. `text` is the template the code's typed constructor formats (`{name}`
/// placeholders, no trailing period); `example` is what triggers it (a config fragment or a
/// command line) and `example_detail` the template filled in for that example. The page renders
/// the example message through [`Diagnostic::coded`], so no page text spells a code or a link.
#[derive(Debug, Clone, Copy)]
pub struct ErrorText {
    /// The code this text belongs to.
    pub code: u16,
    /// The message template, `{placeholder}` per argument.
    pub text: &'static str,
    /// What triggers the code: a config fragment, a command line, a request. May be empty.
    pub example: &'static str,
    /// `text` filled in for `example` (what the operator reads, minus the code and the link).
    pub example_detail: &'static str,
}

impl ErrorText {
    /// Whether `detail` is an instance of `text`: every `{placeholder}` matches any non-empty run
    /// and every other byte matches itself. The drift check between a page's example and the
    /// template the code's constructor formats.
    #[must_use]
    pub fn matches(&self, detail: &str) -> bool {
        fn go(t: &str, d: &str) -> bool {
            match t.find('{') {
                None => t == d,
                Some(open) => {
                    let Some(close) = t[open..].find('}') else {
                        return t == d;
                    };
                    let (lit, rest) = (&t[..open], &t[open + close + 1..]);
                    let Some(after) = d.strip_prefix(lit) else {
                        return false;
                    };
                    (1..=after.len())
                        .filter(|&i| after.is_char_boundary(i))
                        .any(|i| go(rest, &after[i..]))
                }
            }
        }
        go(self.text, detail)
    }
}

/// Declares a contract-owned coded message: the template as a `pub const` and a typed constructor
/// that formats exactly that template (the compiler checks every `{placeholder}` against the
/// arguments). For codes the contract itself must emit; host codes get the same pair generated
/// from `catalog.toml`.
#[macro_export]
macro_rules! coded_text {
    ($(#[$meta:meta])* $vis:vis fn $fn:ident($($arg:ident),* $(,)?) => $diag:path, $text_const:ident = $text:literal) => {
        #[doc = concat!("The message template of [`", stringify!($fn), "`].")]
        pub const $text_const: &str = $text;
        $(#[$meta])*
        #[cold]
        $vis fn $fn($($arg: impl ::core::fmt::Display),*) -> $crate::diagnostic::Coded {
            $diag.coded(format!($text, $($arg = $arg),*))
        }
    };
}

/// A registration is named with a word the section reserves. Contract-owned: the section splitter
/// in [`crate::section`] refuses it, and the host catalog re-exports this row.
pub const CONFIG_RESERVED_NAME: Diagnostic = Diagnostic {
    code: 3101,
    class: Class::Config,
    slug: "config-reserved-name",
    title: "A registration is named with a reserved word",
    severity: Severity::Fatal,
    summary: "Inside a section that registers named entries (`<kind>s:` — the root term each plane \
              declares), a few keys belong to Busbar: the \
              section-level `hooks`, `upstream_credentials` and `usage_observations`, and the \
              core-owned settings: the member-set key each plane declares, `routes`, `insecure_transport`, `breaker`, `on_exhausted`, \
              `affinity`, `gates`, `tier`, `repeatable`, `work`, `timeout`, `rate_card` and `fees`. \
              A registration that takes one \
              of those names cannot be told apart from the setting, so the configuration is refused \
              at `--validate` and at startup.",
    action: "Choose a registration name distinct from the section and plane settings. Then run `busbar --validate`. \
             The reserved names and what each is for are tabled in docs/configuration.md \
             (Reserved names).",
    since: "1.6.0",
    retired: false,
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
    fn multiline_details_keep_the_last_items_period() {
        let rendered = CONFIG_RESERVED_NAME
            .coded("configuration:\n  - first.\n  - last.")
            .to_string();
        assert!(rendered.ends_with("\n  - first.\n  - last."));
    }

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
