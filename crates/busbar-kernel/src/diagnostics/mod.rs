// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The diagnostics catalog: every operator-facing `warn!`/`error!` carries a stable
//! `BUSBAR-NNNN` code an operator can paste into the docs and land on an entry that says what
//! it means, whether it needs action, and what to do.
//!
//! This module is the SINGLE SOURCE OF TRUTH (the "internal_errors" registry). Its entries are
//! the `diagnostics!` table below; each becomes a [`Diagnostic`] const, and [`REGISTRY`] collects
//! them all. The `docs/diagnostics.md` page and
//! `docs/diagnostics.json` are GENERATED from `REGISTRY` (see [`render_markdown`]/[`render_json`])
//! and a test asserts the committed files match a fresh render, so the docs can never drift.
//!
//! ## Codes
//!
//! `BUSBAR-NNNN`. The thousands digit is the [`Class`]; the last three are the member. Codes are
//! append-only and immutable: retiring a diagnostic sets `retired: true` and keeps the number, so
//! an operator's old logs stay resolvable. Never recycle a number.
//!
//! ## Emitting
//!
//! Use [`diag_warn!`](crate::diag_warn), [`diag_error!`](crate::diag_error),
//! [`diag_debug!`](crate::diag_debug) instead of the bare `tracing` macros. They
//! attach the `diag = "BUSBAR-NNNN"` field so the code shows in every line and is greppable:
//!
//! ```ignore
//! use crate::diagnostics::{diag_warn, DURABLE_WRITETHROUGH_BELOW_FLOOR};
//! diag_warn!(DURABLE_WRITETHROUGH_BELOW_FLOOR, seq, durable_floor, "seq predates the durable floor");
//! ```
//!
//! ## Severity → level
//!
//! [`Severity::BenignRecurring`] is the log-spam bucket: expected, self-healing, may fire per
//! request/tick — it lives at `debug!` or a `warn!`-once latch, NEVER an unlatched `warn!`.
//! [`Severity::Actionable`] is a `warn!`/`error!` at human cadence (latched if it can recur).
//! [`Severity::Fatal`] is a boot refusal / exit.

mod coded_member_sets;
mod emit;
pub use emit::emit;

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/catalog_tests.rs"]
mod catalog_tests;

pub use busbar_contract::diagnostic::{Banner, Class, Diagnostic, Severity};

/// ONE RUNTIME CATALOGUE: the neutral built-ins ([`REGISTRY`]) and the plane-contributed and
/// plugin-declared entries the composition root folded, lent by value. `Copy`: the root folds once
/// and leaks the fold, and every reader (the plugin observer, the main log's declared-diagnostic
/// line, a rendered page) holds the same rows by pointer.
#[derive(Clone, Copy, Debug)]
pub struct Catalogue {
    installed: &'static [&'static Diagnostic],
}

impl Catalogue {
    pub const NEUTRAL: Catalogue = Catalogue { installed: &[] };

    #[must_use]
    pub const fn lent(installed: &'static [&'static Diagnostic]) -> Catalogue {
        Catalogue { installed }
    }

    #[must_use]
    pub fn installed(self) -> &'static [&'static Diagnostic] {
        self.installed
    }

    #[must_use]
    pub fn all(self) -> Vec<&'static Diagnostic> {
        REGISTRY
            .iter()
            .copied()
            .chain(self.installed.iter().copied())
            .collect()
    }

    #[must_use]
    pub fn by_code(self, code: u16) -> Option<&'static Diagnostic> {
        REGISTRY
            .iter()
            .copied()
            .chain(self.installed.iter().copied())
            .find(|d| d.code == code)
    }
}

/// Declares each built-in diagnostic as a `pub const` and lists them, in the table's order, in
/// [`REGISTRY`]. An entry is `NAME = code, Class, Severity, "slug", "since", retired,` then its
/// title, summary and action; `NAME in path;` re-exports a const defined at `path` instead.
///
/// OPERATOR MESSAGES. An entry an operator reads as a message (a config refusal, a CLI error, a
/// migration warning) continues `=> constructor(placeholder, ..) "template"`, optionally followed
/// by `, example "<what triggers it>"` and `, detail "<the template filled in for it>"`. The
/// template has a `{name}` per argument and no trailing period; the constructor is the const's name
/// in lower case and lists the template's placeholders in order of first appearance. It becomes
/// `coded::<constructor>(..)`, which formats exactly that template (the compiler checks every
/// placeholder against the arguments) and renders `BUSBAR-NNNN: <text>. See <docs page>`; its
/// text and example land in [`TEXTS`] for the code's docs page. Call sites never spell a code, a
/// link or the template: they call the constructor.
macro_rules! diagnostics {
    ($($(#[$meta:meta])* $name:ident
        $(= $code:literal, $class:ident, $severity:ident, $slug:literal, $since:literal,
            $retired:literal, $title:literal, $summary:literal, $action:literal
            $(=> $ctor:ident($($arg:ident),*) $text:literal
                $(, example $example:literal)? $(, detail $detail:literal)?)?)?
        $(in $($segment:ident)::+)?;)*) => {
        $(
            $(#[$meta])*
            $(pub const $name: Diagnostic = Diagnostic {
                code: $code,
                class: Class::$class,
                slug: $slug,
                title: $title,
                severity: Severity::$severity,
                summary: $summary,
                action: $action,
                since: $since,
                retired: $retired,
            };)?
            $(pub use $($segment)::+::$name;)?
        )*
        /// The host's built-in diagnostics, in the table's order. Plane-contributed ones are not
        /// here: the composition root folds them into the [`Catalogue`] it lends, and the full
        /// runtime catalog is [`Catalogue::all`].
        pub static REGISTRY: &[&Diagnostic] = &[$(&$name,)*];

        /// Typed constructors for the templated codes: `coded::<const name in lower case>(..)`
        /// builds the code's operator message from its catalog template.
        pub mod coded {
            pub use super::coded_member_sets::*;
            $($($(
                #[doc = concat!(
                    "Builds the operator message of [`super::",
                    stringify!($name),
                    "`] from its catalog template."
                )]
                #[cold]
                #[must_use]
                pub fn $ctor($($arg: impl ::core::fmt::Display),*)
                    -> ::busbar_contract::diagnostic::Coded {
                    super::$name.coded(::core::format_args!($text $(, $arg = $arg)*))
                }
            )?)?)*
        }

        /// The page text of every templated host code, in the table's order.
        pub static TEXTS: &[::busbar_contract::diagnostic::ErrorText] = &[$($($(
            ::busbar_contract::diagnostic::ErrorText {
                code: $code,
                text: $text,
                example: concat!("" $(, $example)?),
                example_detail: concat!("" $(, $detail)?),
            },
        )?)?)*];
    };
}

// THE HOST DIAGNOSTICS CATALOG. Codes are `BUSBAR-NNNN`: the thousands digit is the class. They
// are append-only: a retired code keeps its number (`retired` is `true`). Add an entry anywhere
// (the rendered docs sort by code), then regenerate the docs:
// `UPDATE_DIAGNOSTICS=1 cargo test -p busbar catalogue_tests`.
diagnostics! {
    /// RETIRED in 1.6.0: operational environment overrides are migration input only.
    DEPRECATED_ENV_VAR_HONORED = 3021, Config, Actionable, "deprecated-env-var-honored", "1.5.0", true,
        "A deprecated environment variable is set and still honored — RETIRED",
        "RETIRED. Serving no longer applies deprecated operational environment overrides. Move the provider, worker and upstream HTTP settings they set into config.yaml; old file-overlay selection is read only by the one-time upgrade boot.",
        "Run the 1.6 migration before serving, review and validate its output, then remove the retired variables from launchers. See docs/migration-1.6.md. See BUSBAR-3029.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    DURABLE_WRITETHROUGH_BELOW_FLOOR = 1001, Durability, BenignRecurring, "durable-writethrough-below-floor", "1.6.0", true,
        "Durable audit write-through skipped (seq at or below the recovered floor) — RETIRED",
        "RETIRED. Nothing emits this code: the durable audit log is the journal-backed audit log, whose write, read-back and chain failures report as BUSBAR-2044, BUSBAR-2047 and BUSBAR-2043.",
        "Nothing emits this code. See BUSBAR-2044.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    DURABLE_SECOND_WRITER_DETACH = 1002, Durability, Actionable, "durable-second-writer-detach", "1.6.0", true,
        "Durable audit log has another writer — this node detached its durable sink — RETIRED",
        "RETIRED. Nothing emits this code: the durable audit log is the journal-backed audit log, whose write, read-back and chain failures report as BUSBAR-2044, BUSBAR-2047 and BUSBAR-2043.",
        "Nothing emits this code. See BUSBAR-2044.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    DURABLE_AUDIT_RING_UNRECONCILED = 1003, Durability, Actionable, "durable-audit-ring-unreconciled", "1.6.0", true,
        "Durable audit write-through held — ring not yet reconciled with the durable tail — RETIRED",
        "RETIRED. Nothing emits this code: the durable audit log is the journal-backed audit log, whose write, read-back and chain failures report as BUSBAR-2044, BUSBAR-2047 and BUSBAR-2043.",
        "Nothing emits this code. See BUSBAR-2044.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    DURABLE_AUDIT_WRITETHROUGH_FAILED = 1004, Durability, Actionable, "durable-audit-writethrough-failed", "1.6.0", true,
        "Durable audit write-through failed (entry retained in the in-memory ring) — RETIRED",
        "RETIRED. Nothing emits this code: the durable audit log is the journal-backed audit log, whose write, read-back and chain failures report as BUSBAR-2044, BUSBAR-2047 and BUSBAR-2043.",
        "Nothing emits this code. See BUSBAR-2044.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    DURABLE_AUDIT_BACKFILL_GAP = 1005, Durability, Actionable, "durable-audit-backfill-gap", "1.6.0", true,
        "Durable audit chain has an unrepairable gap (a seq was pruned before it persisted) — RETIRED",
        "RETIRED. Nothing emits this code: the durable audit log is the journal-backed audit log, whose write, read-back and chain failures report as BUSBAR-2044, BUSBAR-2047 and BUSBAR-2043.",
        "Nothing emits this code. See BUSBAR-2044.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    AUDIT_CHAIN_VERIFY_FAILED = 2001, Audit, Actionable, "audit-chain-verify-failed", "1.6.0", true,
        "Durable audit chain failed hash-chain verification at boot (tamper evidence) — RETIRED",
        "RETIRED. Nothing emits this code: a durable audit log that fails hash-chain verification reports as BUSBAR-2043.",
        "Nothing emits this code. See BUSBAR-2043.";

    /// A read-modify-write apply found the Store overlay unreadable/corrupt; refuses to overwrite it.
    CONFIG_OVERLAY_CORRUPT_REFUSE_WRITE = 3003, Config, Actionable, "config-overlay-corrupt-refuse-write", "1.6.0", false,
        "Config overlay unreadable/corrupt on apply (refusing to overwrite)",
        "An admin apply tried to read-modify-write the config overlay but found the existing overlay present yet unreadable/corrupt, so busbar REFUSED to overwrite it — a blind overwrite would drop the hook AND group deletion tombstones every section carries and could resurrect a deleted item. This apply was NOT persisted.",
        "Preserve a copy of the existing Store overlay, then repair it or recover a known-good backup before re-applying. Check that the recovered overrides and deletion tombstones are intact. Remove the overlay only deliberately after reconciling the lost overrides and tombstones against config.yaml: removal can resurrect deleted hooks or groups. Until recovery, admin config mutations are refused rather than persisted.";

    /// A read-modify-write apply found the overlay written by a NEWER busbar; refuses to overwrite it.
    CONFIG_OVERLAY_VERSION_TOO_NEW_RMW = 3004, Config, Actionable, "config-overlay-version-too-new-rmw", "1.6.0", false,
        "Config overlay written by a newer busbar on apply (refusing to overwrite)",
        "An admin apply found the config overlay was written by a NEWER busbar than this binary, so busbar REFUSED to overwrite it: this binary cannot represent everything the newer overlay holds, and a write would silently discard whatever it does not understand. This apply was NOT persisted.",
        "Apply config mutations from a busbar at least as new as the one that wrote the overlay, or roll the overlay back to a version this binary understands. This binary serves on the overlay it can read but cannot persist changes to it.";

    /// RETIRED in 1.6.0: nothing emits it. An unreadable Store overlay refuses the boot; it never starts on base config alone.
    CONFIG_OVERLAY_CORRUPT_BASE_ONLY = 3005, Config, Actionable, "config-overlay-corrupt-base-only", "1.6.0", true,
        "Config overlay corrupt at boot (starting on base config.yaml alone) — RETIRED",
        "RETIRED. Nothing emits this code: busbar no longer fails soft onto base config.yaml when the config overlay is unreadable. An unreadable Store overlay refuses the boot or reload (`config overlay in Store is unreadable`), so no API-applied gate is ever disarmed silently.",
        "Nothing emits this code. Fix, remove or restore the Store overlay, or boot once with `--config-only` to start on config.yaml without it.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    CONFIG_OVERLAY_REJECTED = 3023, Config, Actionable, "config-overlay-rejected", "1.6.0", true,
        "Config overlay rejected at read (the reason, naming the key and the file) — RETIRED",
        "RETIRED. Nothing emits this code: an unreadable overlay refuses the boot or reload, and reports as BUSBAR-3017 on the settings read.",
        "Nothing emits this code. See BUSBAR-3017.";

    /// At boot (or reload) the Store overlay was written by a NEWER busbar; the read refuses (fatal at boot).
    CONFIG_OVERLAY_VERSION_TOO_NEW = 3006, Config, Fatal, "config-overlay-version-too-new", "1.6.0", false,
        "Config overlay written by a newer busbar (boot refuses to start)",
        "At boot the config overlay is intact and meaningful but was written by a NEWER busbar than this one. Ignoring it would run without hooks and groups the operator believes are persisted — security gates included — so the boot REFUSES to start rather than silently disarm them. A reload that meets it is refused the same way.",
        "Boot a busbar at least as new as the one that wrote the overlay, or roll the overlay back to a version this binary understands; `--config-only` boots on config.yaml without it. This is a deliberate boot refusal, not a crash — resolve the version mismatch and restart.";

    /// An overlay patch does not parse against this binary's structs; the entry is dropped whole.
    CONFIG_OVERLAY_PATCH_UNPARSABLE = 3007, Config, Actionable, "config-overlay-patch-unparsable", "1.6.0", false,
        "Config overlay patch does not parse (entry not applied)",
        "The config overlay holds a named-map patch that, merged against base config, does not produce a definition this binary can parse (it faces the same typed `deny_unknown_fields` parse config.yaml does). busbar drops the entry WHOLE rather than half-apply it, so that named definition is never applied and sits inert in the overlay.",
        "Edit or remove the offending overlay entry (the log names the section and entry), then reload. The operator's stored data is untouched; the entry is simply not applied until it parses.";

    /// A plugins.min_versions anti-downgrade floor is not valid semver; the control is disarmed.
    CONFIG_ANTIDOWNGRADE_FLOOR_INVALID = 3008, Config, Actionable, "config-antidowngrade-floor-invalid", "1.6.0", false,
        "plugins.min_versions floor is not valid semver (anti-downgrade disarmed)",
        "A `plugins.min_versions` anti-downgrade floor is not a valid MAJOR.MINOR.PATCH version (e.g. a stray leading `v`). It cannot be satisfied, so the floored plugin is refused, and — more subtly — an operator who believes the anti-downgrade control is armed does not get the protection they configured.",
        "Fix or remove the named `plugins.min_versions` entry so the floor is a bare MAJOR.MINOR.PATCH version. Until then that plugin is refused and the anti-downgrade floor for it is effectively disarmed.";

    /// A plugins.first_party_floors floor is not valid semver; the plugin is refused unconditionally.
    CONFIG_FIRSTPARTY_FLOOR_INVALID = 3009, Config, Actionable, "config-firstparty-floor-invalid", "1.6.0", false,
        "plugins.first_party_floors floor is not valid semver (plugin refused unconditionally)",
        "A `plugins.first_party_floors` floor is not a valid MAJOR.MINOR.PATCH version. It cannot be satisfied, and because a first-party floor REPLACES the binary-version floor, the named plugin is refused UNCONDITIONALLY until this is fixed — a stricter failure than an invalid `min_versions` floor.",
        "Fix or remove the named `plugins.first_party_floors` entry so the floor is a bare MAJOR.MINOR.PATCH version. Until then that first-party plugin is refused on every boot.";

    /// A member set mixes upstream protocols; cross-protocol failover translates via the IR and may lose features.
    CONFIG_MEMBER_SET_HETEROGENEOUS = 3010, Config, Actionable, "config-member-set-heterogeneous", "1.6.0", false,
        "Heterogeneous member set (cross-protocol failover may not preserve all features)",
        "A member set's members span more than one upstream protocol, so cross-protocol failover within the set translates requests and replies via busbar's internal representation (IR) and may not preserve every provider-specific feature. Advisory: the set is valid and serves, but mixed protocols carry a fidelity caveat.",
        "None required if intentional. If a feature is being lost across failover, split the set so each member set is single-protocol, keeping cross-protocol members in a fallback tier rather than the same failover set.";

    /// All configured usage rates for the lane are zero.
    CONFIG_RATE_CARD_ALL_ZERO = 3020, Config, Actionable, "config-rate-card-all-zero", "1.6.0", false,
        "All configured usage rates for this lane are zero",
        "Usage at these rates contributes zero usage-based cost. Configured request fees can still accrue against a budget, and request and usage limits still apply.",
        "If zero usage-based cost is intentional, keep these rates. Otherwise set the lane's declared class rates in its rate card.";

    /// A configured lane lacks rates for declared billable classes; startup continues with a warning.
    CONFIG_RATE_CARD_MISSING = 3026, Config, Actionable, "config-rate-card-missing", "1.6.0", false,
        "Declared billable classes have no configured rate",
        "A plugin declares billable classes for a configured lane, but the plane has no rate card, so usage-based pricing is disabled for it. Startup continues and raw counts remain available. A present rate card is judged instead: a lane it names may leave any declared class unpriced, which is recorded, not billed, and costs nothing, while a configured lane it has no entry for refuses startup (BUSBAR-3118). An explicit zero rate is a configured free class, not a missing rate. Class-parent relationships are reporting and cap projections, not inherited prices.",
        "None required while usage pricing is meant to be off. To bill usage, configure the plane's rate_card, pricing each declared class on each lane (0 explicitly makes it free). Invalid rates, unknown class names and other structural mistakes still prevent startup.";

    /// RETIRED: the global destination allowlist was removed; metadata is always refused.
    CONFIG_DESTINATION_NAMES_METADATA = 3134, Config, Fatal, "config-destination-names-metadata", "1.6.0", true,
        "An allowlist entry names a cloud-metadata destination",
        "RETIRED. The global advanced.allow_destinations setting was removed. Private reach is owned by a declared registration or core-selected provider route. No route grant admits cloud metadata.",
        "Remove advanced.allow_destinations. Set allow_private only on the declared registration that requires private reach; metadata stays refused.";

    /// A retired 1.5.5 cloud-metadata carve-out key is set; no configuration admits cloud metadata.
    CONFIG_METADATA_CARVE_OUT_RETIRED = 3136, Config, Fatal, "config-metadata-carve-out-retired", "1.6.0", false,
        "A retired cloud-metadata carve-out key is set",
        "The configuration sets `security.allow_metadata_hosts`, `security.allow_all_metadata: true` or a provider's `allow_metadata_hosts`. In 1.6.0 cloud metadata is refused for every outbound connection, in every egress class, and no configuration admits it, so these 1.5.5 carve-outs are retired. The configuration is refused rather than read with the carve-out ignored. `security.blocked_metadata_hosts` still extends the denylist.",
        "Remove the keys. A workload that needs cloud credentials uses workload-identity federation (IRSA, AKS workload identity, GKE workload identity federation) through a projected token file, never the instance metadata endpoint.";

    /// RETIRED: the migration no longer rewrites a registration's `allow_private`; the key is kept.
    MIGRATE_PRIVATE_REACH_TO_ALLOWLIST = 3410, Config, Actionable, "migrate-private-reach-to-allowlist", "1.6.0", true,
        "A registration's allow_private was replaced by exact advanced.allow_destinations entries",
        "RETIRED. Nothing emits this code. A registration's `allow_private` is kept: it is core's own boolean at the declared registration and grants private reach to that registration's selected route alone. `advanced.allow_destinations` was removed, and the migration writes no entries to it.",
        "Nothing to do. Keep `allow_private: true` only on a registration that must reach a private target; cloud metadata stays refused whatever is written.";

    /// The migration removed a retired 1.5.5 cloud-metadata carve-out key.
    MIGRATE_METADATA_CARVE_OUT_REMOVED = 3411, Config, Actionable, "migrate-metadata-carve-out-removed", "1.6.0", false,
        "A retired cloud-metadata carve-out key was removed",
        "The migration removed `security.allow_metadata_hosts`, `security.allow_all_metadata` or a provider's `allow_metadata_hosts`, naming each removed entry. 1.6.0 refuses cloud metadata for every outbound connection and no configuration admits it; a destination the carve-out reached is now refused.",
        "If a removed entry reached an instance credential endpoint, move that workload to workload-identity federation (IRSA, AKS workload identity, GKE workload identity federation) through a projected token file.";

    /// Two admitted planes declare one protocol word; the deployment is refused at admission.
    CONFIG_PROTOCOL_WORD_SHARED = 3412, Config, Fatal, "protocol-word-shared-by-two-planes", "1.6.0", false,
        "A protocol word is declared by two loaded planes",
        "Two admitted planes declare the same upstream protocol word (the protocol a `providers:` entry speaks), so the entry could not be given to one of them. The message names the word and both planes. It is refused at startup, on `--validate` and on a configuration reload, even when no entry or registration uses the word.",
        "Load only one of the two planes, or install a plane image that does not declare the word, then restart.";

    /// CALLER-KEY rule 1: a Caller-source member (`upstream_credentials: passthrough`) on a protocol that declares no caller carrier.
    CONFIG_CALLER_CARRIER_UNDECLARED = 3413, Config, Fatal, "config-caller-carrier-undeclared", "1.6.0", false,
        "A passthrough member's protocol declares no carrier for the caller's own key",
        "A member is configured `upstream_credentials: passthrough` (the caller brings its own upstream key), but the plane serving it declares no head field on which a caller may present that key for the member's protocol. Core reads a caller's key only on a carrier the protocol declares, so the member could never be given one. It is refused at startup, on `--validate` and on every configuration apply. The message names the member and the protocol.",
        "Use `upstream_credentials: own` (Busbar's configured key) or `connection` for the member, or install a plane that declares a caller carrier for the protocol.";

    /// CALLER-KEY rule 2: every carrier a passthrough member could read is one the data chain consumes.
    CONFIG_CALLER_CARRIER_CONSUMED = 3414, Config, Fatal, "config-caller-carrier-consumed", "1.6.0", false,
        "A passthrough member's caller carriers are all read by the auth chain",
        "A member is configured `upstream_credentials: passthrough`, but every head field its protocol declares for the caller's own upstream key is also a field the data auth chain reads a credential from (an identity provider's or the `keys` verifier's carrier), or core holds no carriers for a chain position. A credential the gate consumed is never sent upstream, so no carrier is left for the caller's key. It is refused at startup, on `--validate` and on every configuration apply. The message names the protocol's carriers and the chain's.",
        "Have callers authenticate to Busbar on a field the protocol does not declare (for example configure the `keys` verifier's `carriers`), so a declared field stays free for the provider key; or use `upstream_credentials: own`.";

    /// CALLER-KEY rule 4: a member set with passthrough members names two providers or mixes credential sources.
    CONFIG_CALLER_SET_MIXED = 3415, Config, Fatal, "config-caller-member-set-mixed", "1.6.0", false,
        "A member set mixes passthrough members with other providers or sources",
        "A member set holds `upstream_credentials: passthrough` members of more than one provider, or passthrough members beside members that use Busbar's own key or a caller connection. A caller's key is never sent to a second provider and never replaced by the lane's key on failover, so such a set is refused at startup, on `--validate` and on every configuration apply. The message names the set and the providers.",
        "Give each provider's passthrough members a member set of their own, with no member of another credential source.";

    /// CALLER-KEY rule 3: `allow_caller_credential` names a set that is not a passthrough member set.
    CONFIG_CALLER_GRANT_UNKNOWN = 3416, Config, Fatal, "config-caller-grant-unknown", "1.6.0", false,
        "A caller-credential grant names no passthrough member set",
        "A role binding's `allow_caller_credential` names a member set none of whose members is `upstream_credentials: passthrough`. The grant would admit nothing, so it is refused rather than left inert. It is refused at startup, on `--validate` and on every configuration apply. The message names the set.",
        "Name a member set whose members are `upstream_credentials: passthrough`, or `*` for every such set.";

    /// RETIRED before 1.6.0 shipped (designer 2A-sec 19:43, RC3): the refusal of a caller's own key is a runtime auth refusal, BUSBAR-4073. The number is kept so a log line from a pre-release build still resolves; it is never reused.
    RETIRED_CALLER_KEY_REFUSED = 3187, Config, Actionable, "caller-key-refused", "1.6.0", true,
        "The key a caller brought on its passthrough carrier was refused — RETIRED",
        "RETIRED. Nothing emits this code: the refusal of the key a caller brought on its passthrough carrier is a runtime authentication refusal, reported as BUSBAR-4073. The number is kept so a log line from a pre-release build still resolves to this page; it is never reused.",
        "Nothing emits this code. See BUSBAR-4073.";

    /// BYOK K4: a key mint or PATCH names, in `allow_caller_credential`, a set that is no passthrough member set of the live configuration.
    KEY_CALLER_GRANT_UNKNOWN = 3188, Config, Actionable, "key-caller-grant-unknown", "1.6.0", false,
        "A key's caller-credential grant names no passthrough member set",
        "A `POST /keys` or `PATCH /keys/{id}` body's `allow_caller_credential` names a member set that is not a member set of the running configuration whose members are `upstream_credentials: passthrough`. The grant would admit nothing, so the request is refused with 400 and the key is not written. The message names the set. A set removed from the configuration later leaves the key's grant of it granting nothing.",
        "Name a member set of the running configuration whose members are `upstream_credentials: passthrough`, or `*` for every such set. A key that must reach no such set states `allow_caller_credential: []` or leaves it out.";

    /// A plugin declares a retired ABI value or need shape; the plugin or need is refused.
    PLUGIN_DECLARES_RETIRED_ABI_VALUE = 6017, Plugins, Fatal, "plugin-declares-retired-abi-value", "1.6.0", false,
        "A plugin declares a retired ABI value",
        "A plugin declared an operator-infrastructure need over a framed transport that names no config-declared target (`target_from`), a shape the 1.6.0 ABI retired. The operator-infrastructure class is a property of a target the operator configured, never a plugin's choice. The need is refused, naming the transport; the first refusal per instance is logged and audited.",
        "Upgrade the plugin to a release built against busbar 1.6.0. A plugin author declares `target_from` on an operator-infrastructure need.";

    /// The plane JUDGE refusal of the operator-infrastructure egress class (and the offered-name rule): a call that broke an ABI rule and was refused.
    PLUGIN_CALL_REFUSED_ABI_RULE = 6014, Plugins, Actionable, "plugin-call-refused-abi-rule", "1.6.0", false,
        "A plugin call was refused by an ABI rule",
        "A plane's JUDGE intent named the operator-infrastructure egress class (2). That class belongs to a target the operator configured, never to a host a plane names, so the plane JUDGE refuses it: the session is cut as the plane's fault, before any lookup and with no verdict returned. Content-named hosts are judged in the default, provider, open-web or loopback-allowed class. The same code covers the offered-name rule: a TLS name a plugin offers that is not the dialled host is refused. Each plane JUDGE refusal is logged.",
        "Fix the plane to judge a destination it names in the default or open-web class, never in the operator-infrastructure class. For a plugin, upgrade it to a release built against busbar 1.6.0, or report it to its author.";

    /// RETIRED in 1.6.0: nothing emits it. The 1.6.0 ABI has no UPGRADE_VERIFY_OFF flag for a plugin to request.
    PLUGIN_USES_DEPRECATED_ABI_VALUE = 6015, Plugins, Actionable, "plugin-uses-deprecated-abi-value", "1.6.0", true,
        "A plugin requested the retired UPGRADE_VERIFY_OFF flag (refused) — RETIRED",
        "RETIRED. Nothing emits this code: the 1.6.0 plugin ABI has no `UPGRADE_VERIFY_OFF` flag, so a plugin cannot ask to turn off certificate verification on a connection upgrade at all. Transport security is core-held: verified TLS by default, with any deliberate exception in the instance's `insecure_transport` policy. A plugin that declares a retired ABI value is refused at load (BUSBAR-6017), and a call the ABI does not allow is refused (BUSBAR-6014).",
        "Nothing emits this code. See BUSBAR-6017 and BUSBAR-6014.";

    /// RETIRED: a registration's `allow_private` is core's own key again and is not refused.
    CONFIG_PRIVATE_REACH_RETIRED = 3135, Config, Fatal, "config-private-reach-retired", "1.6.0", true,
        "A registration still carries the retired per-registration private-address switch",
        "RETIRED. Nothing emits this code. A plane registration may set `allow_private`: core reads it as a boolean at the registration its plane declares and grants private reach to that registration's selected route alone, never to another registration, a provider, a request-supplied URL or a callback. A value that is not a boolean, or `allow_private` on a stdio registration, is refused naming the registration. `advanced.allow_destinations` was removed; a configuration that still carries it loads, the key is ignored and one warning line says so.",
        "Nothing emits this code. Set `allow_private: true` only on the registration that must reach a private target; cloud metadata and the gateway's own listeners stay refused whatever is written.";

    /// RETIRED: a provider's private reach is its `allow_private: true` alone.
    CONFIG_PROVIDER_DESTINATION_REFUSED = 3025, Config, Actionable, "config-provider-destination-refused", "1.6.0", true,
        "A provider URL names a private or loopback host the destination guard refuses",
        "RETIRED. Nothing emits this code. A provider reaches a private or loopback address only when it sets allow_private: true in config.yaml, whoever wrote its base_url (config.yaml or the providers catalog); writing a base_url is not consent, and without the flag the dial is refused (BUSBAR-5051). The grant is never a global hostname permission, and metadata, link-local and OPEN_WEB stay refused.",
        "Nothing emits this code. For a provider on a private or loopback address, set the provider's allow_private: true in config.yaml; arbitrary requests and strict OPEN_WEB checks do not inherit its private reach.";

    /// RETIRED: a metadata host-list entry that names no host is refused at startup, not warned about.
    CONFIG_METADATA_ENTRY_NAMES_NO_HOST = 3024, Config, Actionable, "config-metadata-entry-names-no-host", "1.6.0", true,
        "A metadata host-list entry names no host (it matches nothing and is dropped) — RETIRED",
        "RETIRED. Nothing emits this code: a metadata host-list entry that names no host is refused at startup by config validation, naming the key and the entry.",
        "Nothing emits this code. Fix the entry config validation names.";

    /// An auth chain entry grants max_admin_scope: full — principals it identifies hold full admin.
    CONFIG_AUTH_CHAIN_FULL_SCOPE = 3011, Config, Actionable, "config-auth-chain-full-scope", "1.6.0", false,
        "auth.chain entry grants max_admin_scope: full",
        "An auth chain entry sets `max_admin_scope: full`, so every principal identified by that module can hold FULL admin authority — the default ceiling is read-only. A security advisory: a compromised or over-broad identity source behind that module becomes an admin-authority source.",
        "Confirm the named module's chain is trusted end to end and that granting full admin to everyone it identifies is intended. Lower `max_admin_scope` (or scope the module's principals) if full admin is broader than needed.";

    /// auth.chain names `keys` and auth.admin_auth is explicitly empty: refused, no credential mints.
    CONFIG_OPEN_ADMIN_MINT = 3012, Config, Actionable, "config-open-admin-mint", "1.6.0", false,
        "auth.chain names `keys` with an empty admin_auth (refused: no admin credential can mint a key)",
        "The auth chain names the built-in `keys` verifier while `auth.admin_auth` is explicitly empty. 1.6.0 has no open admin posture, so the config is refused: an empty admin chain identifies no one, and no admin credential could mint a key.",
        "Delete the auth.admin_auth line to use the default chain `[<operator>, keys]`, where `<operator>` is the name of your identity-providers entry for the first-party plugin that states the operator credential (its `module:` is the name that plugin's own documentation gives). Give that entry `settings: {sha256: \"<digest>\"}`, where `<digest>` is the SHA-256 of your operator bearer secret as 64 lower-case hex characters. To mint a token and its digest: `token=$(openssl rand -base64 32); printf %s \"$token\" | openssl dgst -sha256 -r | cut -d' ' -f1`. Keep the token as a secret and send it as `Authorization: Bearer` followed by the token. Or list the admin providers you use in auth.admin_auth.";

    /// An auth plugin states the operator credential but is not first-party; nothing references it.
    CONFIG_OPERATOR_INERT = 3030, Config, Actionable, "config-operator-inert", "1.6.0", false,
        "An auth plugin states the operator credential but is not first-party (ignored)",
        "An admitted auth plugin states the operator credential, but it is not first-party (not signed by a busbar release key), so it never becomes the operator credential. Nothing in the configuration references it, so it is ignored and the boot continues; each boot also writes an auth.operator.inert audit row naming it.",
        "Remove the plugin from plugins.dir, or narrow plugins.trust so it is not admitted. To make a plugin the operator credential, install the first-party operator credential plugin.";

    /// A gate hook names no `on_error` (so it fails open) and no `timeout_ms` (so its deadline is 1 ms). Warned at boot and by `--validate`.
    CONFIG_HOOK_FAILS_OPEN_DEFAULT_DEADLINE = 3173, Config, Actionable, "config-hook-fails-open-default-deadline", "1.6.0", false,
        "A gate hook fails open under the default 1 ms deadline",
        "A gate hook names no `on_error`, its prompt grant is not `rw`, and its `timeout_ms` is the 1 ms default (left out, or written as 1). It therefore runs under the defaults: a failure or a missed deadline lets the request through (`on_error: nothing`), and the deadline is 1 ms. A hook that does real work, or a host under load, misses a 1 ms deadline, so a slow security gate silently drops out and requests pass unchecked. The configuration is admitted and the defaults are unchanged; this is a warning, once per hook at boot and under `--validate`.",
        "On every gate that must not be skipped, set `on_error: reject` and a `timeout_ms` the hook can meet under load. Set `on_error: nothing` explicitly where letting the request through is the intent; the warning then stops.";

    /// MEDIA-ANSWER-FIRST: a route that takes media sessions on a plane instance hooks reach. Refused at load and by `--validate`, never at call time.
    CONFIG_MEDIA_ROUTE_HOOKED = 3174, Config, Fatal, "config-media-route-hooked", "1.6.0", false,
        "A route that takes media sessions has hooks bound to it",
        "A plane route has a media listen address (`<plane>.routes.<id>.media.listen`), so it can accept media sessions, and hooks reach that plane instance's walks: a global hook, the plane's section `hooks`, or a member set it walks that names gates or an ordering strategy or inherits the `default: true` hook. A media session answers its caller first and walks to its member after that answer, and there is no stage at which a walk after the answer can be shown to hooks, so such a session could never be walked. The configuration is refused at load and by `--validate` rather than ending every such session when it is placed.",
        "Serve media sessions on a plane instance no hook reaches: remove the route's `media.listen`, or remove the hooks that reach that plane instance (its section `hooks`, the global hooks, and the gates and ordering strategy of the member sets it walks)."
        => config_media_route_hooked(plane, route) "plane instance `{plane}` route {route} takes media sessions (`{plane}.routes.{route}.media.listen`) and hooks reach its walks; a walk after a media session's answer cannot be shown to hooks, so remove the route's media listen address or the hooks that reach the plane instance",
        example "calls:\n  hooks: [screen]\n  routes:\n    \"2\": { media: { listen: 127.0.0.1 } }",
        detail "plane instance `calls` route 2 takes media sessions (`calls.routes.2.media.listen`) and hooks reach its walks; a walk after a media session's answer cannot be shown to hooks, so remove the route's media listen address or the hooks that reach the plane instance";

    /// S-PATH-CLAIMS: two route claims of one generation (two plugin instances, one instance's own routes, or a plugin and a plane instance) overlap on one path (the one path-claim rule, `path_claims::first_overlap`, at assembly). Refused before any listener mounts.
    CONFIG_PATH_CLAIM_OVERLAP = 3175, Config, Fatal, "config-path-claim-overlap", "1.6.0", false,
        "Two route claims overlap on one path",
        "Every plugin route (an export instance's scope or route, a hook's route) is judged when the configuration is assembled, before any listener mounts it. Two declarations overlap when they name one method on one path, the path compared with parameter names dropped (`{id}` and `{name}` are one parameter) and letter case ignored. The plugin route table is one table that both listeners read, so an operator route and a data route on one path and method overlap too. Two owners of one route would leave one of them silently unserved or make the mount fail, so the configuration is refused and nothing is mounted.",
        "Keep one of the two instances the message names, or move one of the routes to another path. A hook's routes sit under `/hooks/<instance>/` and an export's under `/exports/<instance>/`; only the scrape sink claims a free path such as `/metrics`."
        => config_path_claim_overlap(second, method, path, first) "{second} cannot claim {method} {path}: {first} already claims it, and a path and method are served by one owner (patterns that differ only in a parameter's name or in letter case are one path)",
        example "export instance prom-a declares GET /observations\nexport instance prom-b declares GET /Observations",
        detail "export instance \"prom-b\" cannot claim GET /Observations: export instance \"prom-a\" already claims it, and a path and method are served by one owner (patterns that differ only in a parameter's name or in letter case are one path)";

    /// S-PATH-CLAIMS: a plugin route is declared at a path its instance may not claim (form, core's paths, or outside the prefix the instance owns alone; `plugin_routes::confine`, at assembly). Refused before any listener mounts.
    CONFIG_PATH_UNCLAIMABLE = 3176, Config, Fatal, "config-path-unclaimable", "1.6.0", false,
        "A plugin route is declared at a path it may not claim",
        "Every plugin route's path is judged when the configuration is assembled, before any listener mounts it. It is refused when it is not a canonical path (it starts with `/`; it has no empty, `.` or `..` segment and no trailing `/`; it holds no percent-encoding, backslash, `?`, `#`, space or control character; a parameter is a whole `{name}` segment and a catch-all a whole `{*name}` segment, the last one), when it is one of core's own paths (the admin API surface, the health probes, `/stats`, the token and connect paths, the delegated-credential surface and every path the installed issuer mounts, compared without letter case), or when it lies outside the prefix its instance owns alone. A hook owns `/hooks/<instance>/` and an export `/exports/<instance>/`; a parameter or catch-all may sit only there, so no route can shadow core or another instance. The scrape sink alone may also claim a literal path outside `/hooks` and `/exports`.",
        "Declare the route under the instance's own prefix, or at a literal path core does not serve. A plugin you did not write is refused as installed: report the message to its publisher."
        => config_path_unclaimable(detail) "{detail}",
        example "export instance prom (the scrape sink) declares GET /{*rest}",
        detail "plugin \"prom\" cannot register /{*rest} — a parameter or catch-all is claimable only under /exports/prom/*, the prefix the instance owns alone";

    /// A store image does not declare FB_ATOMIC_COMMIT; it is refused at `check` and at open (ruling 3, M17).
    CONFIG_STORE_NOT_ATOMIC = 3180, Config, Fatal, "config-store-not-atomic", "1.6.0", false,
        "A store does not declare that one commit applies whole or not at all",
        "The configured store image's describe facts do not carry `FB_ATOMIC_COMMIT`, the store interface's declaration that one commit applies its slot row, every fence and condition and every write together or none of them, on any error, timeout, cancellation or lost connection, and a candidate it does not apply leaves none of its writes behind. Busbar keeps spend, budgets and its journal in the store, and a commit that could land in part could count a charge twice or lose it, so such a store is refused by its own declaration at `--validate` and at boot, before any read or write. The message names the instance and the module.",
        "Install a release of the store plugin built for this busbar that declares `FB_ATOMIC_COMMIT`, or select another store with `store.module`.";

    /// FINISH-g4 (10): a `browser_login` whose `public_url` cannot carry the sign-in's redirect.
    CONFIG_BROWSER_LOGIN_PUBLIC_URL = 3179, Config, Fatal, "config-browser-login-public-url", "1.6.0", false,
        "Hosted login refused: public_url cannot carry its redirect",
        "A provider has a `browser_login` block, so the identity provider sends each signing-in browser back to `<public_url>/auth/token` with the sign-in's code. Top-level `public_url` is unset, is not an absolute URL, carries user info, or is not `https` (`http` is accepted only for a loopback host: 127.0.0.0/8, `::1` or `localhost`), so the code could cross the network in the clear. Boot is refused; a reload or apply keeps the generation already serving. The message names `identity-providers.<name>.browser_login` and never echoes the URL.",
        "Set top-level `public_url` to the absolute `https` URL your users reach Busbar at, with no user info (`http` only for a loopback host), or remove the provider's `browser_login` block.";

    /// FINISH-g4 (10): a `browser_login` with no `auth.signing_key` to key its cookie, sealed state and limiter.
    CONFIG_BROWSER_LOGIN_SIGNING_KEY = 3182, Config, Fatal, "config-browser-login-signing-key", "1.6.0", false,
        "Hosted login refused: auth.signing_key is unset",
        "A provider has a `browser_login` block, but `auth.signing_key` is unset or declared keyless. Hosted login keys its login cookie, the sealed plugin state and the attempt limiter from the signing key: without it every node would key them on its own, so a callback that lands on another node fails, and no self-serve key could be issued. The configuration is refused when it is built. The message names `identity-providers.<name>.browser_login`.",
        "Set `auth.signing_key` to the same secret on every node, or remove the provider's `browser_login` block.";

    /// FINISH-g4 (10): a redirect `browser_login` whose provider settings name no authorization origin.
    CONFIG_BROWSER_LOGIN_NO_AUTHORIZE_ORIGIN = 3177, Config, Actionable, "config-browser-login-no-authorize-origin", "1.6.0", false,
        "Hosted login unserved: a redirect provider names no authorization endpoint",
        "A redirect sign-in sends the browser only to the origin of the authorization endpoint the provider's own settings configure: an absolute `https` URL (`http` only on a loopback host: 127.0.0.0/8, `::1`, `localhost`) with no user info in `authorize_base`, `authorization_endpoint` or `authorize_url` under `identity-providers.<name>.settings`. None of them names such a URL, so that provider's hosted login has no origin it may send a browser to: it is left unserved (its button is not shown, no sign-in through it is started, and a sign-in begun on it answers 404 naming this code) while the generation boots, or reloads, and serves every other login. A provider that leaves its authorization endpoint to its plugin's default names none, and neither does one that names only its `issuer`: an issuer is not an authorization endpoint. This is a warning, once per such provider at boot and on each reload or apply, and under `--validate`; it names `identity-providers.<name>.browser_login`.",
        "Set the provider's authorization endpoint explicitly in its settings, in the setting its plugin documents for it: even where it equals the plugin's default, and even where the issuer's discovery document names it (an issuer is not an authorization endpoint).";

    /// FINISH-g4 (10): a `browser_login` whose plugin or auth instance cannot serve hosted login.
    CONFIG_BROWSER_LOGIN_PLUGIN = 3178, Config, Fatal, "config-browser-login-plugin", "1.6.0", false,
        "Hosted login refused: the provider's plugin cannot serve it",
        "A provider has a `browser_login` block, but this generation opened no auth instance for it, its `kind: auth` image declares no login (M_LOGIN with FB_LOGIN_REDIRECT or FB_LOGIN_CREDENTIAL), its login facts are invalid, or the method is already bound to another auth instance. The generation is refused at bind, so no sign-in button is shown that cannot be completed. Boot is refused; a reload or apply keeps the generation already serving. The message names `identity-providers.<name>.browser_login` and the cause.",
        "Use a `kind: auth` plugin that offers hosted login for the provider, or remove its `browser_login` block to use the provider as a verifier only.";

    /// FINISH-g4 (10): a redirect BEGIN whose plugin answered an authorization URL off the provider's declared origins.
    LOGIN_AUTHORIZE_ORIGIN_REFUSED = 4064, Auth, Actionable, "login-authorize-origin-refused", "1.6.0", false,
        "Hosted sign-in refused: the plugin's authorization URL is off the provider's origin",
        "A login plugin answered a sign-in BEGIN with an authorization URL whose origin is not one the provider's settings declare (`authorize_base`, `authorization_endpoint` or `authorize_url`). The browser is sent nowhere: the user sees a 502 and the refusal is audited as a failed security check. The line names the method and the refused origin, never the URL's path or query. A plugin that does this is misconfigured or compromised.",
        "Check that the provider's authorization setting names the endpoint the plugin signs in through (its issuer is not one), then check the plugin.";

    /// FINISH-g4 (10): a redirect BEGIN whose authorization URL core may not send a browser to.
    LOGIN_AUTHORIZE_URL_REFUSED = 4065, Auth, Actionable, "login-authorize-url-refused", "1.6.0", false,
        "Hosted sign-in refused: the plugin's authorization URL cannot be sent to a browser",
        "A login plugin answered a sign-in BEGIN with an authorization URL that is not an absolute `https` URL (`http` only on a loopback host), carries user info, or is not spelled in printable ASCII, so core will not put it in a `Location` header. The user sees a 502 and no login cookie is set.",
        "Fix the login plugin or its settings so its authorization URL is an absolute `https` URL with no user info.";

    /// FINISH-g4 (10): a redirect BEGIN that reached the page with no sealed plugin state.
    LOGIN_STATE_UNSEALED = 4066, Auth, Actionable, "login-state-unsealed", "1.6.0", false,
        "Hosted sign-in refused: the login plugin's state was not sealed",
        "A redirect sign-in BEGIN reached the login page without the plugin's state sealed for the login cookie, so its callback could never complete. The user sees a 502 and no login cookie is set. This is a defect in the sign-in path, not a user error.",
        "Capture the line's method and report it as a bug; sign-ins through that method fail until it is fixed.";

    /// FINISH-g4 (10): a redirect BEGIN whose sealed plugin state does not fit the login cookie.
    LOGIN_STATE_TOO_LARGE = 4067, Auth, Actionable, "login-state-too-large", "1.6.0", false,
        "Hosted sign-in refused: the login plugin's state does not fit the login cookie",
        "The login plugin's sealed state makes the login cookie larger than 4096 bytes, the most every browser keeps for one cookie. The cookie is refused rather than cut: the user sees a 502 and no cookie is set. The line names the method, the cookie's size and the cap.",
        "Reduce what the login plugin keeps in its state (fewer or shorter scopes or parameters), or use a plugin version that keeps less.";

    /// FINISH-g4 (10): a redirect callback whose login plugin was never entered.
    LOGIN_PLUGIN_NOT_RUN = 4068, Auth, Actionable, "login-plugin-not-run", "1.6.0", false,
        "Hosted sign-in callback refused: the login plugin could not be started",
        "A redirect sign-in callback passed core's checks, but its login plugin was never entered: no login offload permit came free in time (see BUSBAR-4002), the method is no longer bound, or the callback's redirect address is not this generation's. The user sees a 503 and may retry; the sign-in is audited as an outage.",
        "If BUSBAR-4002 is logged too, a login plugin is not returning: restore it. Otherwise check that the provider's auth plugin is running and its `browser_login` is still configured.";

    /// FINISH-g4 (12): a login plugin step that did not answer by core's step deadline.
    LOGIN_PLUGIN_DEADLINE_EXCEEDED = 4069, Auth, Actionable, "login-plugin-deadline-exceeded", "1.6.0", false,
        "Login plugin step dropped at core's deadline (sign-in refused, retryable)",
        "A login plugin did not answer one login step (a begin, a callback or a credential check) within core's 30 s step deadline. Core drops the step, releases its offload permit so a wedged plugin cannot hold one for ever, and refuses the sign-in with a 503 the user may retry. The line names the method and the step.",
        "Investigate the login plugin: its directory bind or identity-provider round trip is hanging. Sign-ins through that method fail until it answers within the deadline.";

    /// FINISH-g4 (7): a redirect BEGIN refused by the node-wide begin ceiling.
    LOGIN_BEGIN_CEILING = 4070, Auth, Actionable, "login-begin-ceiling", "1.6.0", false,
        "Hosted sign-in begin throttled: the node's begin ceiling is spent",
        "This node started as many redirect sign-ins in the current minute as its begin ceiling allows, whatever their sources, so the next begin is answered 429 with Retry-After before any plugin call. Each begin takes a login offload permit and a plugin call, so the ceiling keeps a flood from unknown or many sources from starving sign-ins. The first refusal per minute (each ceiling its own) is logged at warn and always audited, under source node and outside the node's budgets of login audit rows; later ones log at debug. Credential sign-in begins take a node ceiling of their own at the same cap (limiter=credential_begin_ceiling, also with the per-source limiter disabled), counted apart from the redirect begins and callbacks, before the begin step.",
        "If the traffic is real, spread sign-ins over more nodes; if it is a flood, block its sources upstream. Configure `client_address.trusted_proxies` so per-source limits see real client addresses.";

    /// FINISH-g4 (6): a redirect callback refused because its source spent its per-source budget.
    LOGIN_CALLBACK_THROTTLED = 4071, Auth, BenignRecurring, "login-callback-throttled", "1.6.0", false,
        "Hosted sign-in callback or credential form submission throttled: the source or the node spent its budget",
        "One client source sent more sign-in callbacks in the minute than its per-source budget, replayed or mismatched ones included (for example one login cookie replayed for its whole life), or this node took as many callbacks in the minute as its callback ceiling allows (20 x per_source.max_submissions_per_minute, whatever their sources and also with the per-source limiter disabled; counted apart from sign-in begins, so a begin flood never refuses a callback). The callback is answered 429 with Retry-After before the state claim, the store or the plugin is reached. With the per-source limiter disabled the node ceiling is the only bound: one replayed login cookie can spend it, and honest sign-ins on this node are then refused with this code until the minute passes. The first refusal per source and minute is logged at warn; its audit row (`auth.login_throttled`) is written within the node's budget of 60 rejection rows a minute, and a row over that budget is counted in the `auth.login_throttled.suppressed` summary instead. The node ceiling's first refusal each minute is logged at warn and always audited, under source `node` and outside that budget. Later refusals in the minute log at debug. Credential form submissions take a node ceiling of their own at the same cap (limiter=credential_submit_ceiling, also with the per-source limiter disabled), counted apart from every begin and callback, and charged to its source's per-source budget before that ceiling is spent (so a source over its own budget never spends the node's): the next submission is answered 429 before its state claim, the store or the plugin is reached; its first refusal each minute is logged at warn and always audited, under source node and outside that budget.",
        "If one source is refused, it spent its own per-source budget: a replayed login cookie is charged to its source before the node ceiling is spent, so it cannot spend the node's; nothing to do for a single client. If every user arrives from one address (an ingress or load balancer), configure `client_address.trusted_proxies` so busbar sees the real client address. If honest sign-ins are refused by the node ceiling while `auth.login_limits.per_source` is disabled, enable it: the per-source limiter is the remedy, as it keeps one source (one replayed cookie) from spending the node's ceiling. If the node ceiling is reached with the per-source limiter on, the sign-ins come from many sources: spread them over more nodes, or block the sources upstream.";

    /// CRED-ONCE: a credential carrier named as the proof field of core's grant issuer. Refused at load, by `--validate`, on an admin apply and when a chain is assembled, never per request.
    CONFIG_AUTH_CARRIER_PROOF_FIELD = 3181, Config, Fatal, "config-auth-carrier-proof-field", "1.6.0", false,
        "A credential carrier is named as the proof-of-possession field",
        "A data chain would read a credential from the head field that carries a proof of possession (RFC 9449): the `keys` entry's `settings.carriers` names it, or a chain member declares it as a credential header (declared as the member's proof carrier it is legal). A proof is not a credential, and a proof field read as a credential could never be judged, so every request carrying one would be refused. The configuration is refused where it is applied rather than refusing those requests one by one.",
        "Remove the proof field from the `keys` entry's `settings.carriers`, or use a chain member that reads its credential from another header."
        => config_auth_carrier_proof_field(at, carrier) "{at} names `{carrier}`, the field a proof of possession is carried in; a proof is not a credential, so remove it from the carriers";
    /// CALLER-KEY rule 4 across `on_exhausted`: a passthrough member set's fallback, followed transitively, leaves its provider and carrier, or a member set of another source falls back into a passthrough set.
    CONFIG_CALLER_FALLBACK_CROSSES_SOURCE = 3184, Config, Fatal, "config-caller-fallback-crosses-source", "1.6.0", false,
        "A member set's fallback crosses the credential source",
        "A member set whose members are `upstream_credentials: passthrough` falls back (`on_exhausted`, followed through every further fallback) to a member set that is not a passthrough set of the same provider read on the same carrier, or a member set of another credential source falls back into a passthrough set. A caller's key is never sent to another provider, a caller is never served on Busbar's own key when its own fails or is absent, and a lane's walk never spills into a set that sends the caller's key. It is refused at startup, on `--validate` and on every configuration apply. The message names both member sets.",
        "Fall back from a passthrough member set only to a passthrough member set of the same provider, and from any other member set only to a set that is not passthrough; or set `on_exhausted` to reject.";

    /// CALLER-KEY: two outbound auth instances, authored or implicit, would carry one name.
    CONFIG_AUTH_INSTANCE_NAME_SHARED = 3185, Config, Fatal, "config-auth-instance-name-shared", "1.6.0", false,
        "Two outbound auth instances would carry one name",
        "Core names the outbound auth instance it opens for a provider after the provider (`<provider>-outbound`, `<provider>-<protocol>-outbound`, `<provider>-<protocol>-caller-outbound` for a passthrough member's keyless one), and two of those names, or one of them and an authored `identity-providers:` instance, came out the same. Which instance a member is bound to must never depend on which of two same-named instances was opened last, so the configuration is refused at startup, on `--validate` and on every configuration apply. The message names the shared instance name.",
        "Rename one of the providers whose names run together (for example a provider named after another provider and its protocol), or the authored instance.";

    /// CALLER-KEY rules 2-3: a plane image declares a credential word core reserves (a withheld field as a caller carrier, or the caller-credential grant kind).
    PLANE_DECLARES_RESERVED_CREDENTIAL_WORD = 3186, Config, Fatal, "plane-declares-reserved-credential-word", "1.6.0", false,
        "A plane image declares a credential word core reserves",
        "A plane image's description declares, as a head field a caller may present its own upstream key on, a field core never lends upstream: one that frames or routes the upstream request (`host`, `content-length`, `transfer-encoding`, `connection`, `te`, `upgrade`, `trailer`, `keep-alive`), a forwarding field (`forwarded`, any `x-forwarded-*`), any `proxy-*` field, or one that carries a credential to Busbar (`cookie`, a credential field an auth image or the build states, the proof-of-possession field); or it declares `caller_credential`, the grant kind core keeps for `allow_caller_credential`, as a scope kind (a route's walk kind, a checked kind or a resource kind a route selects). Lending a framing or forwarding field would let a declaration smuggle a request; the others would let plugin-written state widen what a caller's credential reaches. The image is refused when its description is read, at startup, on `--validate` and on every configuration apply. The message names the image and the word.",
        "Install a plane image that does not declare the reserved word; report the image to its publisher.";

    /// upstream_credentials: passthrough with a non-empty configured api_key on a provider; key is inert.
    CONFIG_PASSTHROUGH_UNUSED_APIKEY = 3013, Config, Actionable, "config-passthrough-unused-apikey", "1.6.0", false,
        "passthrough provider has a non-empty api_key that is never forwarded (inert config)",
        "A provider is configured with a NON-EMPTY api_key while `upstream_credentials` is `passthrough`, under which the upstream key is the caller's own token (or empty), so the configured api_key is NEVER forwarded — it is inert dead config. A legitimate passthrough provider may itself sign each request and need no static key, hence a warning rather than a hard reject.",
        "If you intended static-key gating, use `upstream_credentials: own` (plus an auth chain). Otherwise clear the referenced provider secret so the config reflects that no static key is used on that passthrough provider.";

    /// Token-exchange could not mint a self-serve key — a keystore/HMAC fault, not a client error.
    TOKEN_EXCHANGE_MINT_FAILED = 4001, Auth, Actionable, "token-exchange-mint-failed", "1.6.0", false,
        "Token-exchange could not mint a self-serve key",
        "An authenticated, authorized token-exchange request could not be completed because minting the self-serve key failed inside busbar (a keystore write or HMAC/signing fault), so the caller receives a 500. The identity was valid; the failure is on busbar's side, not the client's.",
        "Investigate the keystore / signing subsystem — check disk, permissions, and the key-derivation secret. The condition is rare; capture the logged detail and file a bug if it recurs.";

    /// A login plugin is not returning, so its offload permit could not be acquired. Warn-once (latched).
    LOGIN_OFFLOAD_SATURATED = 4002, Auth, Actionable, "login-offload-saturated", "1.6.0", false,
        "Login plugin offload saturated (permit not acquired; login rejected fail-closed)",
        "A login-plugin call could not obtain a blocking-offload permit within the wait window because the offload budget is fully in flight — a login plugin is wedged and not returning. busbar rejects the login fail-closed rather than complete a login it never ran. Warned once on entry to the saturated state; recurrence logs at debug.",
        "Investigate the login plugin (its directory bind or identity-provider round-trip) — it is blocking past its timeout. Restore or restart it; the saturation clears once calls return within budget.";

    /// A login plugin's blocking call panicked; the login is rejected fail-closed.
    LOGIN_PLUGIN_PANICKED = 4003, Auth, Actionable, "login-plugin-panicked", "1.6.0", false,
        "Login plugin call panicked (login rejected fail-closed)",
        "A login plugin's blocking call panicked (the offloaded task returned a join error), so busbar rejects the login fail-closed rather than complete a login it never verified. A panicking plugin is a plugin bug.",
        "Fix the login plugin — a panic on the login path is a bug in that plugin. Capture the logged method/op context and the plugin's own logs; logins via that method fail until it is corrected.";

    /// The auth chain is empty (open relay) — acceptable only in dev. Boot-time config warning.
    AUTH_CHAIN_OPEN_RELAY = 4004, Auth, Actionable, "auth-chain-open-relay", "1.6.0", false,
        "auth.chain is empty (open relay)",
        "The auth chain was built with no verifiers and no keys-in-chain, so every data-plane request is admitted unauthenticated — an OPEN RELAY. This is acceptable only for local development. Emitted once when the chain is built.",
        "Configure `auth.chain` (a `keys` verifier and/or an auth plugin) before exposing busbar to any untrusted network. An open relay in production forwards anyone's traffic on your upstream credentials.";

    /// RETIRED: the deleted kernel router chain emitted it; the native data chain has no blocking-offload permit to wait on. The number is kept so an old log line still resolves.
    AUTH_OFFLOAD_SATURATED = 4005, Auth, Actionable, "auth-offload-saturated", "1.6.0", true,
        "Auth chain offload saturated (permit not acquired; request denied fail-closed) — RETIRED",
        "RETIRED. Nothing emits this code: it came from the kernel router auth chain, which waited for a blocking-offload permit before running the chain. That chain is deleted; the native data chain runs on the async path with no offload permit, so this state cannot occur. A login plugin that is not returning still reports as BUSBAR-4002.",
        "Nothing emits this code. See BUSBAR-4002.";

    /// RETIRED: the deleted kernel router chain emitted it; the native data chain joins no blocking chain task. The number is kept so an old log line still resolves.
    AUTH_CHAIN_PANICKED = 4006, Auth, Actionable, "auth-chain-panicked", "1.6.0", true,
        "Auth chain panicked (request denied fail-closed) — RETIRED",
        "RETIRED. Nothing emits this code: it came from the join of the kernel router auth chain's blocking task, which is deleted. The native data chain runs on the async path with no such task to join. A panicking login plugin still reports as BUSBAR-4003.",
        "Nothing emits this code. See BUSBAR-4003.";

    /// admin_auth names a module with no resolved plugin — a post-boot invariant breach.
    ADMIN_MODULE_UNRESOLVED = 4007, Auth, Actionable, "admin-module-unresolved", "1.6.0", false,
        "admin_auth names a module with no resolved plugin",
        "The admin auth chain named a module that has no resolved plugin, and busbar skipped it fail-closed. This is supposed to be impossible after a successful boot — `AdminAuthChain::build` fails closed on any unresolvable name — so reaching it means the admin-module table drifted from the configured chain.",
        "Investigate the admin auth configuration and plugin load state; a named admin module is missing at runtime. Restart busbar so boot re-resolves the chain, and file a bug with the logged module name if it persists.";

    /// An admin auth plugin is not returning; the admin offload permit could not be acquired. Warn-once.
    ADMIN_OFFLOAD_SATURATED = 4008, Auth, Actionable, "admin-offload-saturated", "1.6.0", false,
        "Admin auth offload saturated (permit not acquired; request denied fail-closed)",
        "The admin auth chain could not obtain a blocking-offload permit within the wait window because the admin offload budget is fully in flight — an admin auth plugin is wedged and not returning. The chain never ran, so busbar denies fail-closed. Warned once on entry to the saturated state; recurrence logs at debug.",
        "Investigate the admin auth plugin — it is blocking past its timeout. Restore or restart it; admin access is denied until admin-chain calls return within budget.";

    /// The admin auth chain did not complete within its deadline (or panicked); denied. Warn-once.
    ADMIN_CHAIN_STALLED = 4009, Auth, Actionable, "admin-chain-stalled", "1.6.0", false,
        "Admin auth chain did not complete in time (request denied fail-closed)",
        "The admin auth chain's offloaded task did not complete within its deadline, or it panicked, so busbar denies the admin request fail-closed rather than admit an unverified operator. Warned once on entry to the stalled state; recurrence logs at debug.",
        "Investigate the admin auth plugin — it is slow or crashing on the admin path. Restore or restart it; admin access is denied until the chain completes within its deadline.";

    /// An admin request was forbidden but its audit record was suppressed (already recorded this window).
    ADMIN_FORBIDDEN_SUPPRESSED = 4010, Auth, BenignRecurring, "admin-forbidden-suppressed", "1.6.0", false,
        "Admin request forbidden (audit record suppressed this window)",
        "An admin request was forbidden (insufficient scope for the path), and a durable audit record for it was suppressed because one was already written for this principal in the current rate window. This is a per-request signal of a CLIENT-side authorization failure, not an operator problem, so it is emitted at debug to avoid log spam under a client that keeps retrying a forbidden call.",
        "None — self-heals; the client is being correctly refused. Persistent volume from one principal indicates a misconfigured client or a probe; the durable audit chain already carries the first occurrence per window.";

    /// `keys` in the auth chain configured alongside upstream_credentials: passthrough. Warn-once (latched).
    KEYS_IN_CHAIN_PASSTHROUGH_CONFLICT = 4011, Auth, Actionable, "keys-in-chain-passthrough-conflict", "1.6.0", true,
        "auth.chain names `keys` alongside upstream_credentials: passthrough",
        "RETIRED. Nothing emits this code. Since BYOK-MODEL, the `keys` verifier and a passthrough member set are allowed together: a keys-verified caller whose key holds the `allow_caller_credential` grant (stated on `POST /keys` or `PATCH /keys/{id}`) brings its own provider key on the carrier the passthrough member reads (`busbar --validate` prints it), which is never the carrier the `keys` verifier reads.",
        "Nothing to do. To let keys-verified callers bring their own provider key, grant `allow_caller_credential` on their key (`POST /keys`, `PATCH /keys/{id}`), naming the passthrough member sets, within the minter's `auth.policy.mint_ceilings` (a minter holding a ceiling may mint it only where the ceiling states `allow_caller_credential`).";

    /// A client presented a principal id unsafe to use as a self-serve subject — a client error.
    SELF_SUBJECT_UNSAFE = 4012, Auth, BenignRecurring, "self-subject-unsafe", "1.6.0", false,
        "Token-exchange refused an unsafe self-serve subject",
        "A token-exchange request presented a principal id that is unsafe as a self-serve subject — empty, containing a '/' route separator or a control character, or carrying a reserved `vk_`/`user:`/`group:` prefix — so busbar refused it with a 403. This is a CLIENT-supplied bad value, not an operator problem, so it is emitted at debug to avoid spam from a misbehaving client.",
        "None — self-heals; the client must present a valid subject id. If a legitimate identity is being rejected, its id needs to be reshaped to avoid the reserved prefixes and separators.";

    /// RETIRED in 1.6.0: nothing emits it. The header auth plugin reports this under its own plugin code.
    EGRESS_APIKEY_INVALID_BYTES = 4013, Auth, Actionable, "egress-apikey-invalid-bytes", "1.6.0", true,
        "Egress API key contains invalid header bytes (auth header omitted) — RETIRED",
        "RETIRED. Nothing emits this code: a static egress credential is presented by the header auth plugin, which reports a credential with bytes invalid in a header value under its own `BUSBAR-<plugin>-NNNN` code (the plugin raised this core number before 1.6.0).",
        "Nothing emits this code. Look up the plugin code in the log line on the plugin's own diagnostics page.";

    /// RETIRED in 1.6.0: nothing emits it. The credential-minting auth plugin reports this under its own plugin code.
    EGRESS_CREDENTIAL_INVALID_BYTES = 4014, Auth, Actionable, "egress-credential-invalid-bytes", "1.6.0", true,
        "Minted egress credential contains invalid header bytes (auth header omitted) — RETIRED",
        "RETIRED. Nothing emits this code: a minted egress credential comes from the credential-minting auth plugin, which reports a minted token with bytes invalid in a header value under its own `BUSBAR-<plugin>-NNNN` code.",
        "Nothing emits this code. Look up the plugin code in the log line on the plugin's own diagnostics page.";

    /// RETIRED in 1.6.0: nothing emits it. The credential-minting auth plugin reports this under its own plugin code.
    EGRESS_CREDENTIAL_EMPTY = 4015, Auth, Actionable, "egress-credential-empty", "1.6.0", true,
        "Credential source returned a 200 with an empty credential — RETIRED",
        "RETIRED. Nothing emits this code: a minted egress credential comes from the credential-minting auth plugin, which reports a token endpoint answering 200 with an empty `access_token` under its own `BUSBAR-<plugin>-NNNN` code.",
        "Nothing emits this code. Look up the plugin code in the log line on the plugin's own diagnostics page.";

    /// RETIRED in 1.6.0: nothing emits it. The credential-minting auth plugin reports this under its own plugin code.
    EGRESS_CREDENTIAL_MINT_FAILED = 4016, Auth, Actionable, "egress-credential-mint-failed", "1.6.0", true,
        "Credential mint (refresh) failed; retrying — RETIRED",
        "RETIRED. Nothing emits this code: a minted egress credential comes from the credential-minting auth plugin, which reports a failed mint under its own `BUSBAR-<plugin>-NNNN` code.",
        "Nothing emits this code. Look up the plugin code in the log line on the plugin's own diagnostics page.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    TRUST_SWEEP_NOT_ATTEMPTED = 4017, Auth, Actionable, "trust-sweep-not-attempted", "1.6.0", true,
        "Scheduled trust sweep could not be attempted (registration not contacted) — RETIRED",
        "RETIRED. Nothing emits this code: the trust book demotes a drifted counterparty and clears it without logging a code.",
        "Nothing emits this code.";

    /// RETIRED: nothing emits it, and no anomaly breaker counts a failed contact. The number is kept so an operator's old logs stay resolvable.
    TRUST_SWEEP_CONTACT_FAILED = 4018, Auth, Actionable, "trust-sweep-contact-failed", "1.6.0", true,
        "Scheduled trust sweep could not authenticate the upstream (failed contact recorded) — RETIRED",
        "RETIRED. Nothing emits this code, and no anomaly breaker counts a failed contact toward suspension (there is none). A registration stops serving only on a drift or an operator's suspension.",
        "Nothing emits this code.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    TRUST_UPSTREAM_DRIFTED = 4019, Auth, Actionable, "trust-upstream-drifted", "1.6.0", true,
        "Upstream drifted from the approved pin (registration demoted) — RETIRED",
        "RETIRED. Nothing emits this code: the trust book demotes a drifted counterparty and clears it without logging a code.",
        "Nothing emits this code.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    TRUST_RECOVERY_HELD = 4020, Auth, BenignRecurring, "trust-recovery-held", "1.6.0", true,
        "Clean trust observation held (recovery backoff not yet elapsed) — RETIRED",
        "RETIRED. Nothing emits this code: the trust book demotes a drifted counterparty and clears it without logging a code.",
        "Nothing emits this code.";

    /// RETIRED: no anomaly breaker suspends a trust registration (the one that was to raise this was never armed and is deleted). The number is kept so an operator's old logs stay resolvable.
    TRUST_REGISTRATION_SUSPENDED = 4021, Auth, Actionable, "trust-registration-suspended", "1.6.0", true,
        "Anomaly breaker suspended a trust registration — RETIRED",
        "RETIRED. Nothing emits this code: no anomaly breaker suspends a trust registration. The one breaker that was to raise it was never armed (no configuration set its thresholds) and is deleted, so a registration stops serving only on a drift or an operator's suspension.",
        "Nothing emits this code.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    TRUST_SWEEP_PANICKED = 4022, Auth, Actionable, "trust-sweep-panicked", "1.6.0", true,
        "Scheduled trust sweep panicked (job continues) — RETIRED",
        "RETIRED. Nothing emits this code: the trust book demotes a drifted counterparty and clears it without logging a code.",
        "Nothing emits this code.";

    /// The core token issuer's expired-record sweep failed; retried on the next tick. Warn-once (latched, transition-only).
    ISSUER_SWEEP_FAILED = 4023, Auth, BenignRecurring, "token-issuer-sweep-failed", "1.6.0", false,
        "Token issuer expired-record sweep failed (retrying next tick)",
        "The core token issuer's sweep of expired records failed for a tick — typically a transient store hiccup — so busbar retries on the next tick. Expired records simply linger until a sweep succeeds. Warned once on entry to the failing state; recurrence logs at debug so a persistent store problem cannot spam.",
        "None if it clears on the next tick. Sustained failures indicate a token issuer store problem worth investigating; expired records accumulate until a sweep succeeds.";

    /// HMAC-SHA256 init failed during request signing — RETIRED: request signing left the host, and no plugin raises this code. The number is kept so a log line from a pre-release build still resolves.
    REQUEST_SIGNING_HMAC_INIT_FAILED = 4024, Auth, Actionable, "request-signing-hmac-init-failed", "1.6.0", true,
        "Request-signing HMAC-SHA256 init failed — RETIRED",
        "RETIRED. Initializing HMAC-SHA256 for per-request egress signing failed, which was documented as unreachable (HMAC-SHA256 accepts a key of any length). Request signing is no longer the host's, and nothing raises this code.",
        "Nothing emits this code.";

    /// The core token issuer has no configured signing_key, so busbar generated one ES256 key and keeps it sealed in the core store. Lives in `appbuild.rs`, but the subject is auth & identity (token signing), so it is a 4000 code.
    ISSUER_EPHEMERAL_SIGNING_KEY = 4025, Auth, Actionable, "token-issuer-ephemeral-signing-key", "1.6.0", false,
        "The token issuer generated its signing key and keeps it in the core store (no signing_key set)",
        "The core token issuer has no `signing_key` configured, so busbar generated one ES256 signing key for the deployment and keeps it in the core store, sealed under `auth.signing_key`. It is generated once: after a restart, and on every node that shares the store and `auth.signing_key`, the issuer signs with the kept key, so the tokens it issued keep verifying. A node that cannot open the kept key serves no issuer rather than generate a second key.",
        "Nothing is needed for issued tokens to outlive a restart. To hold the issuer's signing key in your own secret store instead, set the issuer section's `signing_key` to a secret reference. Keep the core store and `auth.signing_key` (rotate it as the configuration guide describes, which re-seals the kept key): without them the kept key cannot be read.";

    /// A routing hook (a gate or the member set's routing policy) errored; its fallbacks and then `on_error` decide. Warn-once (latched).
    ROUTING_POLICY_FAILED_ON_ERROR_FALLBACK = 5005, Proxy, Actionable, "routing-policy-failed-on-error-fallback", "1.6.0", false,
        "Routing policy failed; on_error fallback applied",
        "A routing hook (a decision gate or the member set's routing policy) returned an ERROR while deciding a request, so busbar went on to its configured fallback hooks and then its `on_error` fallback. A hook binary that is down, crashing, or returning garbage degrades every request in the set to the fallback. Warned once per fault window (until the hook answers again); continued failures log at debug.",
        "Fix the routing-policy hook — check that its process is running, reachable, and returning a valid decision. The member set serves via `on_error` until it recovers.";

    /// A routing hook (a gate or the member set's routing policy) exceeded its deadline; its fallbacks and then `on_error` decide. Warn-once.
    ROUTING_POLICY_DEADLINE_EXCEEDED = 5006, Proxy, Actionable, "routing-policy-deadline-exceeded", "1.6.0", false,
        "Routing policy deadline exceeded; on_error fallback applied",
        "A routing hook (a decision gate or the member set's routing policy) did not answer within its configured timeout, so busbar went on to its configured fallback hooks and then its `on_error` fallback. A slow hook adds latency to every request in the set. Warned once per fault window (until the hook answers again); continued timeouts log at debug.",
        "Investigate why the routing-policy hook is slow (overload, blocking I/O, an undersized deadline). Tune the hook or raise its configured timeout if the latency is legitimate.";

    /// An `on_error` fallback hook answered for a failed gate — a recovery signal.
    ON_ERROR_FALLBACK_ANSWERED = 5007, Proxy, BenignRecurring, "on-error-fallback-answered", "1.6.0", false,
        "on_error fallback hook answered for the failed gate",
        "After a routing gate failed, one of its configured `on_error` fallback hooks answered and decided the request. This is a RECOVERY signal: the fallback chain did its job.",
        "None — informational. The paired gate-failure diagnostic (BUSBAR-5005/5006) names the primary hook to fix.";

    /// An `on_error` fallback hook itself failed; the chain continued. Warn-once (latched).
    ON_ERROR_FALLBACK_HOOK_FAILED = 5008, Proxy, Actionable, "on-error-fallback-hook-failed", "1.6.0", false,
        "on_error fallback hook failed; continuing down the chain",
        "An `on_error` fallback hook itself returned an error, so busbar continued down the fallback chain to the next link (or the reserved terminal). The fallback chain meant to cover a broken primary is itself partly broken. Warned once per fault window.",
        "Fix the failing fallback hook. The request is still served by a later chain link or the terminal policy, but the chain has less depth than configured.";

    /// An `on_error` fallback hook exceeded its deadline; the chain continued. Warn-once (latched).
    ON_ERROR_FALLBACK_DEADLINE_EXCEEDED = 5009, Proxy, Actionable, "on-error-fallback-deadline-exceeded", "1.6.0", false,
        "on_error fallback hook deadline exceeded; continuing down the chain",
        "An `on_error` fallback hook exceeded its deadline, so busbar continued down the fallback chain. Warned once per fault window; continued timeouts log at debug.",
        "Investigate why the fallback hook is slow, or raise its timeout if the latency is expected. The chain still resolves via a later link or the terminal policy.";

    /// A decision-gate hook rejected the request. Normal policy enforcement.
    DECISION_GATE_REJECTED = 5019, Proxy, BenignRecurring, "decision-gate-rejected", "1.6.0", false,
        "Decision gate rejected the request",
        "A decision-gate hook rejected the request; busbar returns the gate's clamped status and sanitized message in the client's native envelope. Normal policy enforcement.",
        "None — self-heals per request; the ROUTE_POLICY rejection counters carry the volume.";

    /// A decision gate's restrict left no eligible lane; on_empty weighted escape.
    DECISION_GATE_RESTRICT_WEIGHTED_ESCAPE = 5020, Proxy, BenignRecurring, "decision-gate-restrict-weighted-escape", "1.6.0", false,
        "Decision gate restrict left no eligible lane; on_empty: weighted escape",
        "A decision gate's restrict left no eligible lane, and its `on_empty` policy is `weighted`, so busbar skips that restriction and falls back to weighted selection across the full member set. Normal advisory-restrict behavior.",
        "None — self-heals per request. If the restriction should be enforced strictly, set its `on_empty` to reject.";

    /// A decision gate's restrict left no eligible lane; on_empty reject (fail-closed).
    DECISION_GATE_RESTRICT_REJECT = 5021, Proxy, BenignRecurring, "decision-gate-restrict-reject", "1.6.0", false,
        "Decision gate restrict left no eligible lane (on_empty: reject)",
        "A decision gate's restrict left no eligible lane and its `on_empty` policy is reject (fail-closed), so busbar refuses the request with HTTP 503: core's `A required gate could not complete. Please retry shortly.` at the hook stage, or `No upstream satisfies a required gate's restriction. Please retry shortly.` when a spill lands in a member set the restriction leaves empty, rather than route to an ineligible lane. This is the correct compliance behavior.",
        "None — self-heals per request; the counters carry the volume. If rejections are unexpected, review the member set's membership tags against the restrict's required tags.";

    /// A routing-policy hook rejected the request. Normal policy enforcement.
    ROUTING_POLICY_REJECTED = 5022, Proxy, BenignRecurring, "routing-policy-rejected", "1.6.0", false,
        "Routing policy rejected the request",
        "A routing-policy hook rejected the request; busbar returns the policy's clamped status and sanitized message in the client's native envelope. Normal policy enforcement.",
        "None — self-heals per request; the ROUTE_POLICY rejection counters carry the volume.";

    /// A routing policy's restrict left no eligible lane; on_empty weighted escape.
    ROUTING_POLICY_RESTRICT_WEIGHTED_ESCAPE = 5023, Proxy, BenignRecurring, "routing-policy-restrict-weighted-escape", "1.6.0", false,
        "Routing policy restrict left no eligible lane; on_empty: weighted escape",
        "A routing policy's restrict left no eligible lane and its `on_empty` is `weighted`, so busbar escapes to full-set weighted selection. Normal advisory-restrict behavior.",
        "None — self-heals per request. Set `on_empty` to reject if the restriction must be enforced strictly.";

    /// A routing policy's restrict left no eligible lane; on_empty reject (fail-closed).
    ROUTING_POLICY_RESTRICT_REJECT = 5024, Proxy, BenignRecurring, "routing-policy-restrict-reject", "1.6.0", false,
        "Routing policy restrict left no eligible lane (on_empty: reject)",
        "A routing policy's restrict left no eligible lane and its `on_empty` is reject (fail-closed), so busbar refuses the request with HTTP 503: core's `A required gate could not complete. Please retry shortly.` at the hook stage, or `No upstream satisfies a required gate's restriction. Please retry shortly.` when a spill lands in a member set the restriction leaves empty, rather than route to an ineligible upstream. Correct compliance behavior.",
        "None — self-heals per request. If unexpected, review the member set's membership tags against the restrict's required tags.";

    /// RETIRED: the boot lane store's single-cell hard-down emitted it; a serving hard-down trips every member-set cell of the member and reports BUSBAR-5039. The number is kept so an old log line still resolves.
    LANE_HARD_DOWN = 5026, Proxy, BenignRecurring, "lane-hard-down", "1.6.0", true,
        "Lane hard-down (breaker trip) — RETIRED",
        "RETIRED. Nothing emits this code: it came from the boot lane store's single-cell hard-down, which no serving path records into. A definitive auth/billing failure on the native egress walk trips the member hard-down in every member set and reports BUSBAR-5039.",
        "Nothing emits this code. See BUSBAR-5039.";

    USAGE_TAP_DECODE_FAILED in busbar_contract::diagnostic;

    CONFIG_RESERVED_NAME in busbar_contract::diagnostic;

    /// The host's metrics recorder failed to install at boot; /metrics will be empty.
    METRICS_RECORDER_INSTALL_FAILED = 5032, Proxy, Actionable, "metrics-recorder-install-failed", "1.6.0", false,
        "Metrics recorder install failed; /metrics will be empty",
        "The host's metrics recorder failed to install at boot, so the /metrics endpoint will be empty for the life of the process. busbar continues serving proxy traffic, but is blind to metrics.",
        "Investigate the boot error (often a duplicate recorder install or a conflicting exporter). Restart busbar after resolving it; /metrics stays empty until then.";

    /// The metrics maintenance (drain) thread failed to spawn at boot.
    METRICS_MAINTENANCE_THREAD_SPAWN_FAILED = 5033, Proxy, Actionable, "metrics-maintenance-thread-spawn-failed", "1.6.0", false,
        "Could not spawn the metrics maintenance thread (histograms aggregate on insertion; other observations drain on scrape)",
        "busbar could not spawn the metrics maintenance (drain) thread at boot. Recorder histograms now aggregate each sample on insertion, so their sample queues stay bounded with no drain, and the other buffered metric observations drain only when /metrics is scraped instead of on a timer. Metrics are still correct but may lag between scrapes.",
        "Investigate the thread-spawn failure (typically OS thread/resource exhaustion). Metrics remain available on scrape; restart after resolving the resource limit for timely draining.";

    /// A /metrics scrape could not list virtual keys; per-key gauges skipped this scrape.
    METRICS_SCRAPE_LIST_KEYS_FAILED = 5034, Proxy, BenignRecurring, "metrics-scrape-list-keys-failed", "1.6.0", false,
        "Metrics scrape: failed to list virtual keys (per-key gauges skipped)",
        "A /metrics scrape could not list virtual keys from the governance store (a transient store hiccup), so it skips the per-key spend/token gauges for this scrape. Other gauges still refresh.",
        "None — self-heals on the next scrape once the store responds. Sustained failures indicate a governance-store problem worth investigating.";

    /// Virtual-key count exceeds the per-key gauge limit; gauges truncated. Warn-once (latched).
    METRICS_KEY_GAUGE_LIMIT_EXCEEDED = 5035, Proxy, Actionable, "metrics-key-gauge-limit-exceeded", "1.6.0", false,
        "Metrics scrape: virtual-key count exceeds the per-key gauge limit (truncating)",
        "The number of virtual keys exceeds the per-key gauge limit (the metrics export instance's `key_gauge_limit` setting), so busbar emits gauges for only the first `limit` keys to bound the exposition's cardinality and scrape-path DB load. Some keys have no per-key series. Warned once until the count drops back under the limit.",
        "Raise the metrics export instance's `key_gauge_limit` setting if you need per-key series for all keys and can afford the cardinality, or reduce the number of active virtual keys. Aggregate group gauges are unaffected.";

    /// A /metrics scrape could not read one key's usage; that key's gauges skipped this scrape.
    METRICS_SCRAPE_KEY_USAGE_READ_FAILED = 5036, Proxy, BenignRecurring, "metrics-scrape-key-usage-read-failed", "1.6.0", false,
        "Metrics scrape: usage read failed; skipping key",
        "During a /metrics scrape, reading one virtual key's usage from the store failed, so busbar skips that key's gauges for this scrape and continues with the rest. Per-key, per-scrape.",
        "None — self-heals on the next scrape. A high volume across keys points to a governance-store problem.";

    /// A /metrics scrape could not read a group ledger bucket; that bucket skipped this scrape.
    METRICS_SCRAPE_GROUP_LEDGER_READ_FAILED = 5037, Proxy, BenignRecurring, "metrics-scrape-group-ledger-read-failed", "1.6.0", false,
        "Metrics scrape: group ledger read failed; skipping bucket",
        "During a /metrics scrape, reading a group budget bucket's ledger from the store failed, so busbar skips that bucket's gauges for this scrape and continues. Per-bucket, per-scrape.",
        "None — self-heals on the next scrape. Sustained failures indicate a governance-store problem.";

    /// A plugin fetch missed on reload. Boot/reload notice. Lives in `appbuild.rs`, but the subject is the plugin loader, so it is a 6000 code.
    PLUGINS_FETCH_RELOAD_MISS = 6001, Plugins, Actionable, "plugins-fetch-reload-miss", "1.6.0", false,
        "plugins.fetch missed on reload",
        "A plugin fetch missed during reload. The fetch miss is a warning. A failed download leaves any existing artifact in place. If the artifact was absent, the failed download does not supply it.",
        "Check the plugin source (registry/URL) and any configured pin for the named artifact, then retry the reload.";

    /// A plugin is present in the directory but not loaded because the trust policy skips it. Lives in `preflight.rs`, but the subject is plugin trust, so it is a 6000 code.
    PLUGIN_SKIPPED_TRUST_POLICY = 6002, Plugins, Actionable, "plugin-skipped-trust-policy", "1.6.0", false,
        "Plugin present but NOT loaded (skipped by trust policy)",
        "A plugin artifact is present in the plugins directory but was NOT loaded because the configured trust policy skipped it (unsigned, an untrusted publisher, or a failed signature/floor check), or because `plugins.trust.fips_strict: true` refused a non-FIPS or unattested artifact under a FIPS backend (reason codes `external_crypto` and `crypto_unattested`). By default (`fips_strict: false`), a FIPS build admits plugins permitted by `plugins.trust` and logs BUSBAR-6022 for any plugin not verified as FIPS-compliant; when `fips_strict: true` is enabled, unverified or known non-FIPS plugins are skipped here. Emitted once per skipped plugin at boot.",
        "If the plugin should load under standard trust rules, sign it with a trusted publisher key or add that publisher to `plugins.trust` (the log names the plugin, file, and reason). Under `fips_strict: true` (`external_crypto` or `crypto_unattested`), install busbar's FIPS-attested release of the plugin or set `plugins.trust.fips_strict: false` to load with BUSBAR-6022 compliance callouts. If the skip is intended, remove the artifact from the directory to silence the notice.";

    /// A plugin was loaded but its signature is UNVERIFIED, permitted by an explicit plugins.trust opt-in. Lives in `preflight.rs`, but the subject is plugin trust, so it is a 6000 code.
    PLUGIN_LOADED_UNVERIFIED = 6003, Plugins, Actionable, "plugin-loaded-unverified", "1.6.0", false,
        "Plugin loaded UNVERIFIED (permitted by an explicit plugins.trust opt-in)",
        "A plugin was loaded even though its signature is UNVERIFIED — its code is running unauthenticated, permitted only because an explicit `plugins.trust` opt-in (`allow_untrusted`) let it through. Security-relevant: unverified plugin code runs in-process with busbar's privileges. Emitted once per such plugin at boot.",
        "Prefer a signed artifact from a trusted publisher and remove the `plugins.trust` opt-in once you no longer need it. If running unverified is a deliberate, understood choice (e.g. a locally-built plugin), the opt-in is what keeps it explicit.";

    /// The RAM (ephemeral) store was resolved while a STATEFUL plane (one carrying per-task state) is configured, so in-flight plane task state is dropped on restart.
    STATEFUL_PLANE_EPHEMERAL_STORE = 7030, Plane, Actionable, "stateful-plane-ephemeral-store", "1.6.0", false,
        "Stateful plane on the in-memory store — plane task state is lost on restart",
        "busbar resolved the in-memory (ephemeral) store while a STATEFUL plane is configured — a plane subject (a registration or a group of them). Such planes carry per-task state that lives only in RAM with this store, so it is DROPPED on restart: a task that was mid-flight when the process restarts will break on its next request. Stateless planes are deliberately NOT warned — a restart costs them nothing, so warning there would be noise. This is a WARN, not a boot refusal: a durable store is opt-in and RAM is the convenience default.",
        "Configure a durable store plugin so plane task state survives a restart. No action is needed if losing in-flight task state on restart is acceptable for this deployment.";

    /// A revocation denylist re-sync is still outstanding from an earlier window; store hasn't answered.
    REVOCATION_RESYNC_OUTSTANDING = 8001, Governance, Actionable, "revocation-resync-outstanding", "1.6.0", false,
        "Revocation denylist re-sync still outstanding from an earlier window",
        "A revocation-denylist re-sync launched in an earlier window has not returned — the governance store has not answered for at least a full sync window — so busbar keeps serving the last-known revocations and does not start a second overlapping read. A peer's revoke may not be visible on this node until the store recovers. The CAS bound rate-limits this warning to once per window.",
        "Investigate the governance store's health and latency. Revocations already known stay enforced (fail-closed); the risk is a NEW revoke made elsewhere not yet reaching this node. Re-sync resumes automatically once the store answers.";

    /// A revocation denylist re-sync store read returned an error; the prior set is kept (fail-closed).
    REVOCATION_RESYNC_FAILED = 8002, Governance, Actionable, "revocation-resync-failed", "1.6.0", false,
        "Revocation denylist re-sync failed (keeping the previously-known revocations)",
        "A revocation-denylist re-sync read from the governance store returned an error, so busbar keeps the previously-known revocations in place (fail-closed: a store blip never widens access) and leaves the set marked stale so the next window retries. A peer's revoke may not be visible on this node until a later sync succeeds.",
        "Investigate the governance store — a transient error self-heals on the next window's retry; sustained failures mean the store is unreachable and cross-node revocations are not propagating.";

    /// A principal id collides with a reserved bucket namespace (group:/vk_); no synthetic key minted.
    GOVERNANCE_KEY_RESERVED_NAMESPACE_COLLISION = 8003, Governance, BenignRecurring, "governance-key-reserved-namespace-collision", "1.6.0", false,
        "Refused to synthesize a governance key (principal id collides with a reserved namespace)",
        "A principal id (attacker-influenceable at the IdP) starts with a reserved ledger-bucket prefix (`group:` or `vk_`), which would alias a group's or a real virtual key's ledger and rate bucket. busbar fails closed and synthesizes NO key for that principal rather than mint a colliding bucket. This is a per-request, caller-side signal, not an operator problem, so it is emitted at debug.",
        "None — self-heals; the principal is correctly refused data-plane access. If a legitimate identity is being rejected, its IdP subject must be reshaped to avoid the reserved `group:` and `vk_` prefixes.";

    /// An unrecognized limit-window word (corrupt/foreign store row); enforced as all-time ('total').
    LIMIT_WINDOW_UNRECOGNIZED = 8004, Governance, Actionable, "limit-window-unrecognized", "1.6.0", false,
        "Unrecognized limit window (enforcing as all-time 'total')",
        "A limit's window word was not recognized — it can only arise from a corrupt or foreign store row, since config parse rejects unknown windows. busbar fails SAFE and enforces the limit as the all-time ('total') window, the tightest enforcement, never wider, and surfaces the value so the corruption is visible instead of silent.",
        "Inspect the governance store row for the named window value — it was written by something other than a validated config load. Enforcement is safe (all-time) in the meantime; correct the row so the intended window applies.";

    /// RETIRED in 1.6.0: nothing emits it. A self-serve refresh writes the new binding and retires the prior one in one commit.
    REFRESH_SELF_INCONSISTENT_BINDING = 8005, Governance, Actionable, "refresh-self-inconsistent-binding", "1.6.0", true,
        "Self-serve refresh left an inconsistent binding (tombstone AND rollback both failed) — RETIRED",
        "RETIRED. Nothing emits this code: a self-serve key refresh no longer tombstones the prior binding and rolls back on failure as two steps. It writes the new binding over the prior one under the subject's claim in one Store commit, so a failure leaves the prior binding as it was and the subject never holds two live bindings.",
        "Nothing emits this code. A failed refresh is answered to the caller as an error.";

    /// RETIRED in 1.6.0: nothing emits it. A self-serve refresh publishes its own commit; no follow-up reconcile runs.
    REFRESH_SELF_CACHE_REFRESH_FAILED = 8006, Governance, Actionable, "refresh-self-cache-refresh-failed", "1.6.0", true,
        "Self-serve refresh: cache reconcile failed after tombstoning the prior binding — RETIRED",
        "RETIRED. Nothing emits this code: a self-serve key refresh publishes the identity commit it made to the in-memory caches directly; there is no follow-up cache reconcile round-trip that can fail.",
        "Nothing emits this code.";

    /// A group was missing at accrual; tokens were ledgered to the key bucket only (self-degrading).
    ACCRUAL_GROUP_MISSING = 8007, Governance, BenignRecurring, "accrual-group-missing", "1.6.0", false,
        "Group missing at accrual (tokens ledgered to the key bucket only)",
        "A group referenced by a key was gone by the time usage was accrued (the group was deleted between admission and accrual), so busbar degrades to ledgering the tokens on the key's own bucket only rather than lose them. The request was already admitted and served; nothing is lost. This is a per-request, self-degrading path, so it is emitted at debug.",
        "None — self-heals; tokens are preserved on the key bucket. Frequent occurrence for one key means a group is being deleted out from under active keys; reconcile the key's group assignment.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    METERING_FLUSH_PARTIAL_FAILURE = 8008, Governance, Actionable, "metering-flush-partial-failure", "1.6.0", true,
        "Metering flush: some keys failed to persist this tick (retained for retry) — RETIRED",
        "RETIRED. Nothing emits this code: metering rows are committed by the cold-path batch, in the same candidate as the audit lines that carry them; there is no separate metering flush that can partly fail.",
        "Nothing emits this code. See BUSBAR-2060.";

    /// Metering write-behind accumulator hit its cap; a new cell was coalesced into an overflow sentinel.
    METERING_PENDING_OVERFLOW_COALESCED = 8019, Governance, Actionable, "metering-pending-overflow-coalesced", "1.6.0", false,
        "Metering accumulator at cap: a cell was coalesced into an overflow sentinel",
        "The write-behind metering accumulator (pending_metering) reached its cap while a NEW (key_id, bucket, lane, provider) cell arrived — a sustained governance-store outage with diverse keys/lanes, where every flush re-queues the failed cells while new ones keep arriving. Rather than grow without bound OR silently drop billable usage, busbar COALESCES the arriving cell's counts into a per-bucket overflow sentinel: the day's token and request TOTALS are preserved, only their per-key/lane/provider ATTRIBUTION is collapsed. Each coalesce also increments busbar_metering_pending_coalesced_total. The metering flush pass emits the warning, at most once per minute, naming how many cells were coalesced since the previous line and the bucket of the latest; the counter carries the running total. If the metering flush is not running, no line is logged and only the counter moves.",
        "Restore the governance store — the accumulator overflows only under a sustained write outage. Usage is not lost (totals are retained under the overflow sentinel key), but once the store recovers the retained deltas flush and normal per-key attribution resumes. A steadily climbing coalesced counter means the outage has outlasted the cap.";

    /// RETIRED in 1.6.0: nothing emits it. delete_key publishes its own commit; no follow-up reconcile runs.
    DELETE_KEY_CACHE_RECONCILE_FAILED = 8009, Governance, Actionable, "delete-key-cache-reconcile-failed", "1.6.0", true,
        "delete_key: tombstone committed and key evicted, but cache reconcile failed — RETIRED",
        "RETIRED. Nothing emits this code: an admin key deletion publishes the identity commit it made and evicts the key from the in-memory caches directly; there is no follow-up full cache reconcile round-trip that can fail.",
        "Nothing emits this code.";

    /// RETIRED in 1.6.0: nothing emits it. rotate_key publishes its own commit and returns the new secret from it.
    ROTATE_KEY_CACHE_RECONCILE_FAILED = 8010, Governance, Actionable, "rotate-key-cache-reconcile-failed", "1.6.0", true,
        "rotate_key: new generation committed, but cache reconcile failed (new secret not returned) — RETIRED",
        "RETIRED. Nothing emits this code: an admin key rotation publishes the identity commit it made and mints the new secret from that commit; there is no follow-up cache reconcile that can fail and lose the secret.",
        "Nothing emits this code.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    BUDGET_FLUSH_PARTIAL_FAILURE = 8011, Governance, Actionable, "budget-flush-partial-failure", "1.6.0", true,
        "Budget flush: some buckets failed to persist this tick (re-marked dirty for retry) — RETIRED",
        "RETIRED. Nothing emits this code: budget counts are committed by the cold-path batch as each node's own rows, in the same candidate as the audit lines that carry them; there is no separate budget flush that can partly fail.",
        "Nothing emits this code. See BUSBAR-2060.";

    /// --config-only boot: the config overlay was not merged; running on base config.yaml/providers.yaml alone.
    OVERLAY_IGNORED = 8012, Governance, Actionable, "safe-mode-overlay-quarantined", "1.6.0", false,
        "CONFIG ONLY: config overlay not merged (running on base config alone)",
        "busbar was booted with `--config-only`, so the persisted config overlay (API-registered hooks) was NOT merged and busbar is running on the operator-owned base config.yaml/providers.yaml alone. This is the intentional escape hatch for an applied hook that harms traffic and re-applies itself every boot. The overlay in the Store is untouched, not deleted. `GET /api/v1/admin/info` lists an `overlay_ignored` entry under `warnings`.",
        "Operator-requested state. Repair or remove the offending overlay entry, then boot WITHOUT `--config-only`. An admin reload, apply or config write in this process re-merges the Store overlay and persists to it.";

    /// RETIRED before 1.6.0 shipped, superseded by [`PROVIDER_API_KEY_UNRESOLVABLE`]: the degrade this code described no longer exists. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened and what replaced it.
    PROVIDER_API_KEY_UNRESOLVED = 8013, Governance, Actionable, "provider-api-key-unresolved", "1.6.0", true,
        "Provider api_key did not resolve (degraded to an empty key) — RETIRED, see BUSBAR-8020",
        "RETIRED. A provider's `api_key` secret reference did not resolve at boot, so busbar degraded that provider to an empty key and started the lane anyway. 1.6.0 removed that degrade: an `api_key` that does not resolve now REFUSES BOOT (BUSBAR-8020), and an upstream that genuinely takes no credential is declared with `api_key: none`.",
        "Nothing emits this code. See BUSBAR-8020.";

    /// A provider api_key SecretRef did not resolve; boot refuses.
    PROVIDER_API_KEY_UNRESOLVABLE = 8020, Governance, Fatal, "provider-api-key-unresolvable", "1.6.0", false,
        "Provider api_key did not resolve (boot refuses)",
        "A provider's `api_key` secret reference could not be resolved — an unset environment variable, a missing file, a value or file that is empty or whitespace-only, an unknown module, or a secret plugin that failed — so busbar refuses to start. It does not fall back to an empty credential: that lane could never authenticate, would report healthy, would be skipped by the health prober (no key, no probe), and would answer every request routed to it with a 401 from the upstream. The diagnostic names the provider and the secret module (`secret module '<module>'`), never the value.",
        "Fix the reference so it resolves (set the variable, mount the file, install and trust the secret plugin), or — if this upstream genuinely takes NO credential, such as a local inference server — declare that explicitly with `api_key: none`, which starts the lane with no credential and sends no auth header. `--validate` reports the same refusal before you deploy.";

    /// RETIRED in 1.6.0: nothing emits it. Usage under an undeclared class is dropped at the plane boundary as BUSBAR-7110.
    METER_CLASS_UNDECLARED = 8022, Governance, Actionable, "meter-class-undeclared", "1.6.0", true,
        "A unit reported a usage class its plane never declared (the line is refused, not billed) — RETIRED",
        "RETIRED. Nothing emits this code: a plane's usage under a class its Statement does not declare never reaches the unit's line. It is dropped where the plane reports it, audited, and reported as BUSBAR-7110.",
        "Nothing emits this code. See BUSBAR-7110.";

    /// auth.chain is written empty (open relay) — emitted at error so an error-only log filter cannot mask it.
    /// A configuration with no `auth:` block is refused with it at validation (#358).
    OPEN_RELAY_NO_AUTH = 8014, Governance, Actionable, "open-relay-no-auth", "1.6.0", false,
        "auth.chain is empty — OPEN RELAY (every request admitted unauthenticated)",
        "The auth chain admits callers that present no credential (`auth: { chain: [anonymous] }`, the operator's explicit open-relay acknowledgement), so every data-plane request is admitted unauthenticated — an OPEN RELAY forwarding anyone's traffic on your upstream credentials. That line is emitted at ERROR (not warn, which an error-only log filter would suppress) and unconditionally on stderr so the state cannot be masked by log configuration. When `auth.role_bindings.anonymous` also holds `allow_caller_credential` (the 1.5.5 passthrough recipe the upgrade carries over), a second line under this code, at WARN and on stderr, says that any caller that can reach the listener may send its own upstream key through a passthrough member set, unidentified; it is said at every boot and on every configuration apply whose configuration holds that grant. A configuration with no `auth:` block is refused with this code instead of booting: busbar never runs an open relay by omission, and the 1.5.5 upgrade writes no `auth:` block for you (it reports the missing block as an action item with the same remedy). Acceptable only for local development.",
        "Add `auth: { chain: [anonymous] }` explicitly to run an open relay, naming under `auth.role_bindings.anonymous` what such a caller may reach (bannered at every boot and audited as `open_relay` in `node.boot`), or configure a chain (`auth: { chain: [keys] }` with virtual keys minted through the admin API, and/or an auth plugin) before exposing busbar to any untrusted network. This is the same open-relay condition as BUSBAR-4004, surfaced at boot. To let only identified callers bring their own provider key, remove `allow_caller_credential` from `anonymous` and grant it on their role binding or on their key (`allow_caller_credential` on `POST /keys` or `PATCH /keys/{id}`).";

    /// A stored recoverable credential opens under neither at-rest key, so it does not authenticate.
    CREDENTIAL_AT_REST_UNOPENABLE = 8023, Governance, Actionable, "credential-at-rest-unopenable", "1.6.0", false,
        "A stored recoverable credential opens under neither at-rest key (it does not authenticate)",
        "A recoverable credential (a signed-request secret) is stored sealed under an at-rest key whose kid does not match the key derived from auth.signing_key on this node, or its row was altered. It answers as an unknown credential: requests signed with it are refused. The refusal is audited once per kid.",
        "Give every node that shares the store the same auth.signing_key, and reload. Rotating auth.signing_key retires the credentials sealed under the old one: re-mint them.";

    /// Recoverable credentials still need re-sealing under the current at-rest key.
    CREDENTIAL_AT_REST_REWRAP_PENDING = 8024, Governance, Actionable, "credential-at-rest-rewrap-pending", "1.6.0", false,
        "Recoverable credentials are not yet re-sealed under the current at-rest key",
        "A boot or reload re-seals every stored recoverable credential stored in the clear before 1.6.0 under the key derived from auth.signing_key. Some rows were not re-sealed on this pass: another node held their claim, the store keeps no claims, or the store refused the write. They still authenticate. When it is the boot's pass that did not complete, over a store that holds no plain refusal record and no sealed state, the node also says that it keeps accepting recoverable credentials stored in the clear until its next boot. The same code reports the plain refusal record in the store's at-rest marker: a record that could not be read (plain is refused for that boot or reload, and nothing is recorded), a record that could not be written (the node refuses plain anyway, and a later boot records it), and a store over which a keyed node ran before but that holds no record (plain is refused from then on, and the record is written; see BUSBAR-8039).",
        "A later boot or reload re-seals them (no further warning). If it persists on a single node, check that the store supports single-use claims and accepts credential writes.";

    /// A recoverable credential written before 1.6.0 is stored in the clear.
    CREDENTIAL_AT_REST_LEGACY_PLAIN = 8025, Governance, Actionable, "credential-at-rest-legacy-plain", "1.6.0", false,
        "A recoverable credential written before 1.6.0 is stored in the clear",
        "A recoverable credential (a signed-request secret) minted by 1.5.5 is stored as v1:plain. It still authenticates. A boot or reload with auth.signing_key configured re-seals it under the key derived from it. Once a keyed boot re-seal pass has completed over the store (recorded in the store's at-rest marker, so it holds across restarts and reloads), or the store holds state a keyed node sealed, a row found stored in the clear is refused instead (BUSBAR-8039).",
        "Configure auth.signing_key and reload; the row is re-sealed and no longer stored in the clear.";

    /// A keyed node refused a recoverable credential stored in the clear after its boot re-seal pass (SA-16).
    CREDENTIAL_AT_REST_PLAIN_REFUSED = 8039, Governance, Actionable, "credential-at-rest-plain-refused", "1.6.0", false,
        "A recoverable credential stored in the clear was refused (the node's boot re-sealed every legacy row)",
        "A node with auth.signing_key configured re-seals, at boot, every recoverable credential (a signed-request secret) stored in the clear as v1:plain. Once that boot pass has completed, every legacy row it could re-seal is sealed, so a v1:plain row the node reads afterwards was not there when the pass ran: it is refused and never used, so requests signed with it are refused, and a later re-wrap pass does not re-seal it. Accepting it would let anyone who can write to the store plant a credential the node then honours. The decision is recorded in the store's at-rest marker, so it holds for every node that shares the store, across restarts and reloads. A store with no record over which a keyed node ran before (its credential or keyset rows are sealed) is treated the same, and the record is written; a marker that cannot be read refuses plain for that boot or reload. The same refusal covers the deployment keyset row and the issuer's kept signing key: one found in the clear is refused, never sealed. Every refusal is counted (busbar_credential_at_rest_plain_refused_total); the line names the credential id and kind, once per credential. Only a store that holds no sealed state and no record (one upgraded from 1.5.5) has its legacy rows re-sealed: a node whose boot pass did not complete over such a store (BUSBAR-8024) reads such a row as before until its next boot, and a node with no auth.signing_key keeps plain as its form.",
        "Treat the row as written by someone with write access to the store: find who wrote it, then revoke the credential and mint a new one. A legacy credential left in the clear by a first keyed boot that stopped before its pass completed is refused the same way: revoke it and mint it again. A refused deployment keyset row or issuer signing key: restore the row from a backup (for the issuer, or set issuer.signing_key). Nothing needs configuring: the refusal is intended.";

    /// A plane member's upstream credential could not be refreshed; the held value is kept until its lease ends.
    UPSTREAM_CREDENTIAL_REFRESH_FAILED = 8026, Governance, Actionable, "upstream-credential-refresh-failed", "1.6.0", false,
        "A plane member's upstream credential could not be refreshed",
        "busbar renews each plane member's upstream_credential off the request path, at half its lease_ttl_ms (at most every five minutes). A renewal failed: the source could not be read (cause resolve: unavailable, internal fault, an empty or non-text value), or the value changed and the auth plugin refused the new one (cause reopen, at ERROR). The value already held is still presented until its lease ends, and the renewal is retried with a jittered backoff. Reported on the first failure, then at most once a minute per member (also after the lease has ended); members on the same source within that minute are counted in its others field. Each report is audited as upstream_credential.refresh, degraded. A member whose lease ends meanwhile has its hops refused (BUSBAR-8027).",
        "Check the source the reference field names (the file, the environment variable or the secret module) and the error field. For cause reopen, the value at the source is one the auth plugin cannot present (for example a header value with illegal characters): correct it at the source. The next successful refresh logs that it refreshed again and is audited as applied.";

    /// A plane member's upstream credential is no longer presented: its lease ended unrenewed, or its source confirmed it revoked.
    UPSTREAM_CREDENTIAL_LAPSED = 8027, Governance, Actionable, "upstream-credential-lapsed", "1.6.0", false,
        "A plane member's upstream credential lapsed or was revoked at its source",
        "A plane member's upstream credential is no longer presented, so every hop on the member is refused (credential_unavailable). Cause lease-expired: its lease_ttl_ms ran out with no successful refresh (reported when the lease ends, whether or not a hop arrives). Cause revoked-at-source: the source answered not-found or permission-denied twice, one second apart, so busbar dropped the credential at once instead of riding out an outage. Reported once per lapse and audited as upstream_credential.refresh, rejected. Refreshes continue; the first that succeeds presents the credential again. The same cause revoked-at-source applies to a plugin instance's secret: when a reference the plugin reads through its secret handle is answered not-found or permission-denied twice, one second apart, the held value is dropped (it stays masked in the plugin's logs), the plugin's next read is refused, and each dropped value is audited as its own plugin.credential.revoke row, rejected (several values dropped in one poll are several rows), naming the instance and the source module, never the value; the first unconfirmed answer before it stays BUSBAR-8028, audited plugin.credential.rotate, degraded.",
        "For revoked-at-source, this is expected after deleting the secret or removing busbar's access to it; restore it to resume. For lease-expired, see the BUSBAR-8026 lines for the member: they name the source and the error. A longer lease_ttl_ms rides out longer outages; a shorter one revokes faster.";

    /// A plugin instance's own rotated credential could not be applied; the running instance is kept.
    PLUGIN_CREDENTIAL_ROTATION_FAILED = 8028, Governance, Actionable, "plugin-credential-rotation-failed", "1.6.0", false,
        "A plugin's rotated credential could not be applied",
        "busbar re-reads every secret reference a running plugin instance has resolved through its secret handles every 30 seconds (a value with a lease renews at its lease end instead). When the source answers different bytes (a rotated token file, for example a workload-identity token), the instance's next request takes the new value with no reload, and the value it replaced stays masked in its logs. This failed: the reference could not be re-read (cause unresolvable): a transient read failure, or the first not-found or permission-denied answer, which is not yet confirmed (a second such answer, one second later, drops the value and is BUSBAR-8027). The running instance keeps the value it holds and the change is retried on the next poll. Reported at most once a minute per instance and audited as plugin.credential.rotate, degraded; an applied change, and the first good poll after a failure, are audited as applied.",
        "Check the reference and the error field: the source (the file, the variable or the backend) could not be read. Fix it at the source. If the old material expires first, the plugin's own calls fail until the new material is read.";

    PLUGIN_TICK_FAILED in busbar_contract::diagnostic;

    /// A store settings SecretRef does not resolve at boot; restart-to-apply, so it WILL fail next restart.
    STORE_SECRET_REF_UNRESOLVED = 8015, Governance, Actionable, "store-secret-ref-unresolved", "1.6.0", false,
        "Store settings hold a secret reference that does not resolve here",
        "A governance-store `settings` value holds a secret reference that does not resolve on this boot. busbar warns rather than fails, because the store is restart-to-apply and staging a ref whose secret the orchestrator mounts on the next deploy is a legitimate workflow. But if the secret is still absent at the next restart, THAT restart will fail in resolve_settings before serving.",
        "Ensure the named store secret reference resolves before the next restart. If you are staging it for an upcoming deploy, no action now; otherwise fix the reference so the next restart does not die resolving it.";

    /// The in-memory (ephemeral) governance store was selected; keys/usage/ledgers and admin config changes reset on restart.
    GOVERNANCE_STORE_EPHEMERAL = 8016, Governance, Actionable, "governance-store-ephemeral", "1.6.0", false,
        "Governance store is in-memory (ephemeral) — state resets on restart",
        "busbar selected the in-memory (ephemeral) governance store, so virtual keys, groups' usage, and ledgers live only in RAM and are LOST on restart. This is the default when no durable store plugin is configured — fine for a trial or local development, but not for anything that must retain keys or spend across restarts. Admin-API config changes are held in the same RAM: live ones apply until restart; restart-only ones (including creating or replacing an exporter) are refused, because the restart would discard them.",
        "Configure a durable governance store plugin for persistence if keys, usage, or budgets must survive a restart. No action is needed for ephemeral/dev use. To change a restart-only setting or add an exporter, edit config.yaml and restart.";

    /// Durable store is configured with keys but keys-in-chain is off; durable keys are inert.
    DURABLE_KEYS_INERT = 8017, Governance, Actionable, "durable-keys-inert", "1.6.0", false,
        "Durable keys are inert (keys exist but `keys` is not in the running auth chain)",
        "A durable governance store holds virtual keys, but the running auth chain does not include the `keys` verifier, so those keys enforce nothing — every request bypasses key-based governance. Emitted at ERROR (not warn, which an error-only log filter would suppress) and unconditionally on stderr, the same pattern as the open-relay banner, so the inert state cannot be masked by log configuration.",
        "Add `keys` to `auth.chain` so the durable keys actually gate traffic, or remove the keys if key-based governance is not intended. Until then, minted keys are dead weight.";

    /// RETIRED in 1.6.0: nothing emits it. A native audit restore that cannot read the Store fails the boot.
    BOOT_AUDIT_RESTORE_READ_FAILED = 9001, Boot, Actionable, "boot-audit-restore-read-failed", "1.6.0", true,
        "Durable audit log could not be read at boot (starting with an empty ring) — RETIRED",
        "RETIRED. Nothing emits this code: busbar never starts on an empty audit ring. The admin audit is restored from its native Store records at boot, and a Store read that fails there fails the boot with the error, rather than serve without its history. An unreadable record and a broken chain still report as BUSBAR-2047 and BUSBAR-2043.",
        "Nothing emits this code. See BUSBAR-2047 and BUSBAR-2043.";

    /// RETIRED in 1.6.0: nothing emits it. Audit history from 1.5 is converted by the one-time upgrade, not at every boot.
    BOOT_AUDIT_MIGRATE_FAILED = 9012, Boot, Actionable, "boot-audit-migrate-failed", "1.6.0", true,
        "Legacy audit table could not be migrated into the durable journal seam at boot — RETIRED",
        "RETIRED. Nothing emits this code: serving boots do not copy a legacy audit table. A 1.5 deployment's records, audit history included, are converted once by the 1.6 upgrade, which refuses rather than continue on a partial copy.",
        "Nothing emits this code. See docs/migration-1.6.md.";

    /// The TLS accept loop is failing persistently (fd exhaustion?); busbar backs off. Backoff-latched.
    TLS_ACCEPT_PERSISTENT_FAILURE = 9002, Boot, Actionable, "tls-accept-persistent-failure", "1.6.0", false,
        "TLS accept loop failing persistently (backing off)",
        "A TLS listener's accept loop is failing persistently — commonly file-descriptor exhaustion — so busbar backs off before retrying rather than spin hot on the error. On unix each of the N data-plane workers runs its own accept loop, so the warning can fire from one worker or from several at once. The warning is already rate-limited by the backoff delay, so each loop fires at a human cadence, not per failed accept.",
        "Investigate the accept failure — most often the process fd limit (raise `ulimit -n` / the systemd `LimitNOFILE`) or a resource leak holding sockets open. Each listener keeps retrying with backoff and recovers on its own once accepts succeed.";

    /// The telemetry bank's slot table is full; further label sets fall back to the metrics macros. Warn-once.
    TELEMETRY_SLOT_TABLE_FULL = 9003, Boot, BenignRecurring, "telemetry-slot-table-full", "1.6.0", false,
        "Telemetry slot table full (further label sets fall back to the metrics macros)",
        "The telemetry bank's pre-registered slot table reached its cap, so further label sets fall back to the ordinary metrics macros instead of a reserved slot — correct, just slower on that path. Warned ONCE per table (a latch), never per registration, so it cannot spam.",
        "None — self-heals; the fallback path is correct. If a deployment legitimately needs more distinct label sets than the slot cap, that cap is a build-time bound; the metrics remain accurate via the fallback in the meantime.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    PLANE_TASK_CHAIN_VERIFY_FAILED = 2041, Audit, Actionable, "plane-task-chain-verify-failed", "1.6.0", true,
        "Per-task provenance chain failed hash-chain verification on restore (tamper) — RETIRED",
        "RETIRED. Nothing emits this code: the engine keeps no plane task store.",
        "Nothing emits this code.";

    PLANE_CALLLOG_CHAIN_VERIFY_FAILED = 2042, Audit, Actionable, "plane-calllog-chain-verify-failed", "1.6.0", true,
        "Plane per-call records failed hash-chain verification on restore (tamper evidence) — RETIRED",
        "RETIRED. Nothing emits this code. It reported a principal's persisted plane per-call records that did not verify against their own hash chain at boot (tamper evidence); they were restored and the chain resumed from the broken tail.",
        "Nothing emits this code. The per-call log is a plane's declared chained record kind, appended and resumed by the host's generic journal; a chain that does not verify from its stored tail is BUSBAR-2048.";

    PLANE_AUDITLOG_CHAIN_VERIFY_FAILED = 2043, Audit, Actionable, "plane-auditlog-chain-verify-failed", "1.6.0", false,
        "Admin audit records failed hash-chain verification on restore (tamper evidence)",
        "The persisted admin audit records were read at boot through the durable journal seam but do NOT verify against their own hash chain, which is tamper evidence. They are still restored and the chain resumes from the broken tail, because refusing here would convert a detection control into a deletion primitive — anyone able to write to the store could delete audit history by corrupting one record.",
        "Treat the durable governance store as compromised until explained: capture it for forensic review before it is overwritten, then restore from a trusted backup once the cause is understood.";

    PLANE_JOURNAL_RESUME_CHAIN_BROKEN = 2048, Audit, Actionable, "plane-journal-resume-chain-broken", "1.6.0", false,
        "A plane journal scope failed hash-chain verification on resume (tamper evidence)",
        "A plane journal scope that had been evicted from the in-memory cache was read back from the durable store to take its next record, and the persisted tail does NOT verify against its own hash chain, which is tamper evidence surfaced at runtime rather than at boot. The chain resumes from the broken tail and the write is not refused, because refusing here would convert a detection control into a deletion primitive.",
        "Treat the durable governance store as compromised until explained: capture it for forensic review before it is overwritten, then restore from a trusted backup once the cause is understood.";

    /// The audit notary could not stamp a page (SEALING-FIX §3.3).
    AUDIT_STAMP_FAILED = 2049, Audit, Actionable, "audit-stamp-failed", "1.6.0", false,
        "The audit notary could not stamp a page (lines stay durable and linked)",
        "The background audit notary signs the newest audit line fingerprint every audit.seal_every milliseconds, and that one stamp vouches for every line before it. It could not, and the field reason says why: its signer failed or timed out three times in a row or gave an invalid signature (reason=signer), or its signer thread exited (reason=signer_panic); the store refused or did not confirm the staged stamp, or the final page at shutdown was not staged (reason names the journal error); journal staging closed before the notary stopped (reason=closed); the journal failed for this process (reason names it), or the notary task itself stopped (reason=panic). At boot, the Bootstrap signer that signs restart pages, break notices and checkpoints exited or was not handed over (reason=bootstrap_signer_panic, live pages stay blocked), a restart page or break notice could not be signed (reason=signer), boot signing or its confirmation keeps failing (live pages stay blocked meanwhile), or this boot's original audit receipts could not be certified. The notary's cut of an Ephemeral journal (which drops rows its stamps already cover) was refused, keeps going undecided, or its task ended (reason=truncate): an undecided cut is re-driven, otherwise cuts stop for this process and the journal keeps its rows. Requests are not affected and every line is still durable and linked; only the stamp is missing. Stamping resumes on its own after a transient failure, with a capped backoff of up to one second, and an Info line follows the first success. If the notary stopped for good, the next busbar process on this host seals the unstamped tail after restart or records a chain break.",
        "Check the field reason. For signer: check the audit signing key or KMS secret plugin. For a journal error, closed or truncate: check the store health (truncate costs only space: the journal keeps rows it could have dropped). For panic, signer_panic or bootstrap_signer_panic: restart the process when convenient and report the log; until then lines are unstamped but durable.";

    /// The oldest unstamped audit line is older than the stall threshold (SEALING-FIX §5.1).
    AUDIT_NOTARY_STALLED = 2050, Audit, Actionable, "audit-notary-stalled", "1.6.0", false,
        "Audit lines have gone unstamped for too long",
        "The oldest audit line no stamp covers yet is older than the alert threshold (ten times audit.seal_every, at least one second). The notary is backing off a failing signer or store, or it has stopped. Lines are durable and linked; a crash now leaves a longer unstamped tail for the next process on this host to seal or report.",
        "Look for BUSBAR-2049 just before this line and act on its reason. The gauge audit_unstamped_age_ms shows the current age.";

    AUDIT_SEALED_AFTER_RESTART = 2054, Audit, BenignRecurring, "audit-sealed-after-restart", "1.6.0", false,
        "An unstamped audit tail was sealed after a restart",
        "A busbar process stopped before its audit notary stamped its last lines. On restart, the node itself (same holder) or the next process on the same host walked the links from the last valid stamp to the tail, found them intact and no longer than any crash leaves, and signed one after_restart page over exactly those lines with the deployment key. The verifier reports such pages under restart_sealed, apart from live pages, with the sealer node and the down interval.",
        "None: this is the designed outcome of a crash. Look for the crash itself (exit code, kill, host restart) if it was not expected.";

    AUDIT_CHAIN_BROKEN_AT_BOOT = 2055, Audit, Actionable, "audit-chain-broken-at-boot", "1.6.0", false,
        "An audit chain is broken after its last valid stamp; the tail is recorded, never sealed",
        "On restart the walk from a node's last valid audit stamp to its tail failed: a line does not link or hash (link, sequence, digest), a body does not decode (decode), a stamp failed its own check (stamp), a legacy line carries no signature (unsigned), the tail has no stamp of this node on this host (unanchored), it follows a clean-shutdown page (after_final), it is longer than any crash leaves (span), the walk ran out of budget (budget), or a fenced node has no seal row (unsealed_fenced). A signed break notice records the node, the last good line and the unsealed range; no stamp vouches for those lines. Boot continues.",
        "Treat the named lines as unauthenticated until explained: compare the store with a backup or the export of earlier audit pages. The fields node, last_good, unsealed_from, unsealed_to and reason locate the damage.";

    AUDIT_PREDECESSOR_REFUSED = 2056, Audit, Actionable, "audit-predecessor-refused", "1.6.0", false,
        "A crashed predecessor on this host was not sealed",
        "The start-up predecessor sealer found a node on this host that it may not seal: the process has no host name (host_unknown), the node's host or archive row does not match its id reservation (assignment), its last stamp names another host (foreign_host), its liveness at this process's start cannot be shown (sibling_unknown), its seal row does not verify (seal_row_invalid), its records use a recipe this build cannot read (recipe_unsupported), or a step failed for good (permanent). No seal outcome was written for it; any completed writer fence remains in force, and its tail stays reported as unauthenticated, and the next process on the host retries it.",
        "For host_unknown, set HOSTNAME to a value unique to the machine. For assignment or seal_row_invalid, treat the store as tampered until explained. For the rest, check the store and start the next process on the host.";

    AUDIT_PREDECESSOR_SEAL_FAILED = 2057, Audit, Actionable, "audit-predecessor-seal-failed", "1.6.0", false,
        "Sealing a crashed predecessor is failing and is retried",
        "A step of sealing a crashed predecessor's audit tail (fence, tail read, sign or seal write) failed or did not answer within one second. The step is retried on a capped backoff of up to one second, and a write is never dropped mid-flight. An Info line follows once the node is sealed.",
        "Check the store's health and the audit signing key. If the process stops first, the next process on the host seals the node.";

    /// An amendment record names a class this build does not know (DES-EXPORT-1.6 r3 §2).
    AUDIT_AMEND_CLASS_UNKNOWN = 2059, Audit, Actionable, "audit-amend-class-unknown", "1.6.0", false,
        "An amendment record names a class this build does not know",
        "At boot the amendment chain was read back from the store and a record names an amendment class (the word after its hashes) that this build does not know. The record is never taken into the amendment run, and neither is anything that links after it: they are set aside and named in the restart findings. Boot continues. In a rolling upgrade a newer release writes classes an older one cannot read; otherwise the record was damaged or written by something that is not busbar.",
        "If any node in the deployment runs a newer busbar, upgrade this node (https://getbusbar.com/download). If every node runs this release, treat the amendment chain as tampered until explained: capture the store for forensic review before it is overwritten, then restore from a trusted backup."
        => audit_amend_class_unknown(word) "unknown amendment class `{word}`: written by a newer busbar, or the chain is damaged; if every node runs this release, treat it as tampering (upgrade: https://getbusbar.com/download)",
        example "a 1.6.0 node restarts over an amendment chain a later release extended",
        detail "unknown amendment class `content`: written by a newer busbar, or the chain is damaged; if every node runs this release, treat it as tampering (upgrade: https://getbusbar.com/download)";

    /// The audit flusher or the money writer has not committed for longer than the stall limit,
    /// max(2 s, 3 x the flush interval) (design 2, A8; `governance::batch::commit::stall_limit`).
    DURABILITY_STALLED = 2060, Audit, Actionable, "durability-stalled", "1.6.0", false,
        "Records have not been committed for longer than the stall limit; requests that need a record are refused",
        "Two writers commit once every advanced.usage_flush_interval_ms: the audit flusher (what every core handed over) and the node's money writer (its batch of accrued spend and metering). The stall limit is the larger of two seconds and three flush intervals. Raised by the audit flusher when its last successful commit is older than the stall limit, or the node's journal failed: until a commit succeeds, a request that would create a record (a metered request, an administrative request) is answered 503 with the code durability_unavailable and readiness reports not ready; a health check keeps answering. Raised by the money writer when money has waited unsaved for longer than the stall limit with no batch committed: until a batch commits, a request that would create money is answered 503 with the code durability_unavailable. Records and money already handed over are kept and retried at every flush while the process lives. Service resumes by itself when a commit succeeds.",
        "Check the store's health and the field reason. If the store is unavailable, restore it: the engine resumes on its own. If reason names a failed journal, restart the process.";

    /// A unit's captured audit facts are over `MAX_AUDIT_BYTES` or failed to serialize: a bounded
    /// record is kept in their place (`plane_driver::money::captured_facts`), once per unit.
    AUDIT_FACTS_BOUNDED = 2061, Audit, Actionable, "audit-facts-bounded", "1.6.0", false,
        "Captured audit facts kept as a bounded record (over the size limit or unserializable)",
        "A running request's audit facts (its identity, operation class, origin, destination, rate card, policy epoch and hooks) are captured with its unit checkpoint when it opens and at each checkpoint, and are kept whole up to 1 MiB (1048576 bytes). Facts over that size, or facts busbar failed to serialize, are never dropped: the unit keeps a bounded record in their place, a JSON object with oversize (or unserializable) set to true, bytes (the full size of the facts; for unserializable facts, the bytes written before the failure) and sha256 (the lowercase hex SHA-256 of those same bytes). The request is never cut for it. Logged once per unit, with the fields unit, kind and bytes.",
        "Nothing is needed for the request, which runs as normal. If it recurs, find what makes the unit's facts large (very many or very long labels or hook facts) and reduce it. Report an unserializable case as a defect.";

    TERMINAL_AUDIT_STAGE_FAILED = 2051, Audit, Actionable, "terminal-audit-stage-failed", "1.6.0", false,
        "A request terminal audit original could not be staged",
        "The journal refused the terminal audit original before native confirmation. The request fails instead of reporting success without its audit evidence; a response already being sent terminates with an error. The journal and audit chain positions do not advance for the refused original. The counter busbar_audit_stage_failures_total counts these failures.",
        "Check store availability and journal custody pressure. A closed journal can also indicate shutdown. Do not assume an upstream operation was undone when its terminal audit failed.";

    EXPORT_LOSS_OBSERVED = 2052, Audit, Actionable, "export-loss-observed", "1.6.0", false,
        "An exporter first observed lost delivery or failed evidence",
        "The exporter retained its first delivery-loss, capture-refusal or audit-integrity failure for transfer to native audit custody. This warning is emitted once per logical instance. Later observations still update their distinct counters. Held ciphertext is not lost delivery.",
        "Check the exporter destination, admission and audit availability. Inspect the export counters for current counts. This warning does not mean that native audit has confirmed the first-loss record.";

    EXPORT_LOSS_UNCONFIRMED = 2053, Audit, Actionable, "export-loss-unconfirmed", "1.6.0", false,
        "Exporter loss evidence remains unconfirmed or a producer reported after quiescence",
        "The observer could not yet confirm its retained first-loss evidence, or an exporter called it after shutdown observation intake closed. The original remains retained; an accepted native audit original is never replaced by a retry. Shutdown cannot report successful observation settlement while evidence or a late callback is unresolved.",
        "Restore native audit availability and allow settlement within the existing shutdown budget. A callback after producer quiescence indicates a runtime lifecycle defect. Preserve stderr and the incomplete-shutdown report.";

    PLANE_AUDITLOG_WRITE_FAILED = 2044, Audit, Actionable, "plane-auditlog-write-failed", "1.6.0", true,
        "Admin audit record could not be written through the durable journal seam (evidence lost) — RETIRED",
        "RETIRED. Nothing emits this code: the admin audit queue has no dropping path. A row its bound refuses is held by its owner, in order, or the operator mutation is refused 503 audit_unavailable before it acts; each refusal counts in busbar_audit_queue_refusals_total and raises the coalesced audit.backpressure event.",
        "Nothing emits this code. Watch busbar_audit_queue_refusals_total and the audit.backpressure event; a sustained rate means the store is not keeping up with audit appends.";

    PLANE_CALLLOG_ROW_UNREADABLE = 2045, Audit, Actionable, "plane-calllog-row-unreadable", "1.6.0", true,
        "Persisted plane per-call record could not be decoded on restore (skipped, not dropped) — RETIRED",
        "RETIRED. Nothing emits this code. It reported a persisted plane per-call record that could not be decoded at boot and was counted and skipped rather than abort the whole restore.",
        "Nothing emits this code. The per-call log is a plane's declared chained record kind, appended and resumed by the host's generic journal; a chain that does not verify from its stored tail is BUSBAR-2048.";

    PLANE_JOURNAL_ROW_UNREADABLE = 2046, Audit, Actionable, "plane-journal-row-unreadable", "1.6.0", false,
        "Persisted journal record could not be reframed on restore (skipped, not dropped)",
        "A scoped journal record could not be reframed at boot — a body from a store format no released build wrote, or a corrupt row. It is COUNTED and SKIPPED per-record rather than allowed to abort the whole rehydrate (which would drop every OTHER scope's working set), but the skip is reported here so a silently lost evidence row is never invisible. Usually an engine-version mismatch or a corrupt store.",
        "Note the scope. If many rows are unreadable, suspect a store format mismatch after an upgrade or downgrade; capture the durable governance store for review.";

    PLANE_AUDIT_ROW_UNREADABLE = 2047, Audit, Actionable, "plane-audit-row-unreadable", "1.6.0", false,
        "Persisted admin audit record could not be decoded on restore (skipped, not dropped)",
        "A persisted admin audit record could not be decoded at boot on the neutral `plane_records` path — a body from a store format no released build wrote, or a corrupt or tampered row. It is COUNTED and SKIPPED per-record rather than allowed to abort the whole restore, but the skip is reported here so a silently lost evidence row on this tamper-evidence surface is never invisible. On the admin audit log an undecodable row may be tamper evidence, not merely a format mismatch.",
        "Treat the durable governance store as suspect: if rows are unreadable on a store a released build wrote, capture it for forensic review before it is overwritten and restore from a trusted backup once the cause is understood.";

    /// RETIRED in 1.6.0: nothing emits it. The header auth plugin reports this under its own plugin code.
    PROTO_AUTH_INVALID_HEADER_BYTES = 7087, Plane, Actionable, "proto-auth-invalid-header-bytes", "1.6.0", true,
        "Egress credential has invalid header bytes (auth header omitted) — RETIRED",
        "RETIRED. Nothing emits this code: an egress bearer credential is presented by the header auth plugin, which reports a credential with bytes invalid in a header value under its own `BUSBAR-<plugin>-NNNN` code (the plugin raised this core number before 1.6.0).",
        "Nothing emits this code. Look up the plugin code in the log line on the plugin's own diagnostics page.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    PLANE_TASK_ROW_UNREADABLE = 7089, Plane, Actionable, "plane-task-row-unreadable", "1.6.0", true,
        "Persisted plane task row could not be read back (not resumable) — RETIRED",
        "RETIRED. Nothing emits this code: the engine keeps no plane task store.",
        "Nothing emits this code.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    PLANE_SSRF_CALLBACK_AT_STORE = 7090, Plane, Actionable, "plane-ssrf-callback-at-store", "1.6.0", true,
        "SSRF-refused push callback reached the task store (dropped) — RETIRED",
        "RETIRED. Nothing emits this code: the engine keeps no plane task store.",
        "Nothing emits this code.";

    APPROVAL_LEDGER_UNREACHABLE_REFUSED = 7091, Plane, Actionable, "approval-ledger-unreachable-refused", "1.6.0", true,
        "Spent-approval ledger unreachable — redemption refused — RETIRED",
        "RETIRED. Nothing emits this code. It reported an approval redemption refused because the shared spent-approval ledger could not be reached.",
        "Nothing emits this code.";

    PLANE_CALLLOG_EMPTY_CHAIN = 7092, Plane, Actionable, "plane-calllog-empty-chain", "1.6.0", true,
        "Durable plane call log enumerates a principal with NO records — RETIRED",
        "RETIRED. Nothing emits this code. It reported a durable plane call log that named a principal but produced no records for it.",
        "Nothing emits this code. The per-call log is a plane's declared chained record kind, appended and resumed by the host's generic journal; a chain that does not verify from its stored tail is BUSBAR-2048.";

    PLANE_CALLLOG_WRITE_FAILED = 7093, Plane, Actionable, "plane-calllog-write-failed", "1.6.0", true,
        "Durable plane per-call record could not be written (evidence lost) — RETIRED",
        "RETIRED. Nothing emits this code. It reported a durable plane per-call record that could not be written while the call was still served.",
        "Nothing emits this code. The per-call log is a plane's declared chained record kind, appended and resumed by the host's generic journal; a chain that does not verify from its stored tail is BUSBAR-2048.";

    /// RETIRED in 1.6.0: nothing emits it. A quarantine is kept durably before it applies; a failed write refuses it.
    PLANE_DEMOTION_WRITE_FAILED = 7094, Plane, Actionable, "plane-demotion-write-failed", "1.6.0", true,
        "Durable plane demotion record could not be written — RETIRED",
        "RETIRED. Nothing emits this code: a plane's quarantine of a counterparty is written to the Store before it applies, and a write that fails refuses the decision to the plane, so nothing is ever demoted only in the current process.",
        "Nothing emits this code. A refused decision names the Store failure to the plane; restore the Store's write path.";

    /// RETIRED in 1.6.0: nothing emits it. A cleared quarantine is kept durably before it applies; a failed write refuses it.
    PLANE_DEMOTION_CLEAR_FAILED = 7095, Plane, Actionable, "plane-demotion-clear-failed", "1.6.0", true,
        "Durable plane demotion record could not be cleared — RETIRED",
        "RETIRED. Nothing emits this code: clearing a plane's quarantine of a counterparty is written to the Store before it applies, and a write that fails refuses the decision to the plane, so a cleared quarantine never reappears after a restart.",
        "Nothing emits this code. A refused decision names the Store failure to the plane; restore the Store's write path.";

    PLANE_DEMOTIONS_UNREAD = 7096, Plane, Actionable, "plane-demotions-unread", "1.6.0", false,
        "Durable plane demotion records could not be read at boot",
        "The durable plane demotion records or the operator's trust verdicts could NOT be read when a plane instance was admitted, so the instance was refused rather than re-open an upstream this deployment demoted or stand over a revoke it cannot see. Usually a durable store-read outage.",
        "Restore the durable governance store's read path and restart so persisted demotions are re-applied before a listener binds.";

    /// A plane instance declares a record kind the kernel keeps its own records under; the instance is refused at its admit.
    PLANE_RECORD_KIND_RESERVED = 7106, Plane, Actionable, "plane-record-kind-reserved", "1.6.0", false,
        "A plane declares a record kind the kernel keeps its own records under (the plane is refused)",
        "A plane's Statement declares a record kind that the kernel keeps its own records under (`ticket`, where a minted ticket's record is kept). A plane's declared kind names the rows its retention rule governs, so admitting it would let that plane purge the kernel's records under its own rule. busbar refuses the plane instance at its admit, so the boot (or the reload) that would open it fails, naming the instance and the kind. Nothing of the instance is registered.",
        "Use a plane build that does not declare a kernel record kind: rename the plane's record kind (it is the plugin author's word, in its Statement's record kinds) and rebuild. There is no configuration override; the kernel's kinds are never shared.";

    /// An admin `plane_record_write` named a record kind the kernel keeps its own records under; the write is refused.
    PLANE_RECORD_WRITE_KERNEL_KIND = 7107, Plane, Actionable, "plane-record-write-kernel-kind", "1.6.0", false,
        "An admin plane record write named a kernel record kind (the write is refused)",
        "`POST /api/v1/admin/plane-record-write` named a record kind the kernel keeps its own records under (`audit`, `usage_residual`, `demotion`, `trust_decision` or `ticket`). A plane may declare one of these (for example `demotion`), but the rows under it are the kernel's own, for example its durable demotion record of a quarantined upstream, and no write made in a plane's name may alter them. busbar answers `403 forbidden` naming the kind, writes nothing, and seals the refusal on the administrative audit ring as `rejected`.",
        "Do not write kernel records through the plane record verb. To lift a quarantine, approve the counterparty with `POST /api/v1/admin/trust/approve`, which clears its durable demotion. Write a plane's own records under a kind that is not the kernel's.";

    /// A plane's JUDGE intent ran with no destination judge installed: core answers `DEST_INTERNAL` (fail closed).
    PLANE_JUDGE_UNAVAILABLE = 7108, Plane, Actionable, "plane-judge-unavailable", "1.6.0", false,
        "A plane's destination judge is not installed (every JUDGE answers internal)",
        "A plane asked core to judge a destination (the JUDGE intent) and the process has no destination judge installed, so core answered `DEST_INTERNAL` (fail closed) for it, and every later JUDGE answers the same until a judge is installed. The plane never learns an address, and a plane that dials nothing is unaffected. busbar logs this once per process.",
        "Install the destination judge the process builds at boot (the egress guard that backs plane JUDGE), then restart. Until then a plane that depends on JUDGE refuses the destinations it would have judged.";

    /// A plane reported USAGE for a class its Statement never declared; core drops it and audits `plane_usage_undeclared`.
    PLANE_USAGE_UNDECLARED = 7110, Plane, Actionable, "plane-usage-undeclared", "1.6.0", false,
        "A plane reported usage for a class it never declared (the usage is dropped)",
        "A plane instance reported USAGE (or an expected or observed count) under a billable class its Statement does not declare (`D_USAGE_CLASS`). busbar drops the count: nothing is checkpointed or billed for it, and the unit's other classes are unaffected. Each drop is audited as `plane_usage_undeclared` (verdict `degraded`) under the request's principal, naming the unit and the class.",
        "Fix the plane to report only classes it declares, or declare the class in the plane's Statement and rebuild it. Until then the dropped usage is not billed.";

    /// A plane reported USAGE with more than six decimal places; core rounds it half-even to micro-units and audits `plane_usage_rounded`.
    PLANE_USAGE_ROUNDED = 7111, Plane, BenignRecurring, "plane-usage-rounded", "1.6.0", false,
        "A plane reported usage with a scale past micro-units (the quantity is rounded)",
        "A plane instance reported USAGE with a scale above 6. The ledger counts in micro-units, so busbar rounded the quantity half-even to six decimal places before checkpointing or billing it. Each rounding is audited as `plane_usage_rounded` (verdict `degraded`) under the request's principal, naming the unit and the class.",
        "None needed for a plane that reports at most nine decimal places and tolerates micro-unit rounding. If the rounding matters, have the plane report in a coarser unit so the quantity fits six decimal places.";

    /// A unit nested into a route another plane instance claims, with no operator grant naming it; core refuses it and audits `nest_refused`.
    PLANE_NEST_CROSS_CLAIM = 7113, Plane, Actionable, "plane-nest-cross-claim", "1.6.0", false,
        "A plane nested into a route another plane instance claims (the nest is refused)",
        "Plane isolation is enforced: a unit may nest only into routes its own plane instance claims. A nest whose selected route is claimed by another plane instance, with no operator `child_dispatch` grant naming that route, is refused before anything runs, opens money or reserves input, whatever that route's auth class. Each refusal is audited as `nest_refused` (verdict `refused`) under the parent's principal, naming the parent unit, the asking and the selected instance.",
        "If the plane is meant to call another plane's route, the operator grants it explicitly with a hook `child_dispatch` grant naming that plane, operation and target. Otherwise fix the plane to nest only into its own routes.";

    /// A plane instance asked core to resolve more names through JUDGE than its allowance; core refuses the lookup and counts it.
    PLANE_JUDGE_RATE_LIMITED = 7114, Plane, Actionable, "plane-judge-rate-limited", "1.6.0", false,
        "A plane instance is past its JUDGE lookup rate (lookups past it are refused)",
        "A plane instance asked core to judge destinations that need a name lookup (the JUDGE intent with `JUDGE_RESOLVE`) faster than its allowance: 64 lookups a second per plane instance, in bursts of 128. The lookup is not made: core answers `DEST_UNRESOLVABLE`, counts the refusal, audits it as `plane_judge_rate_limited` at most once a minute per plane instance (the row names the instance and states the refusals held since the last row, never the destination), and the plane's other work is unaffected. A judgement the name alone decides needs no lookup and costs none of the allowance. This bound sits on top of the limit on lookups in flight at once. busbar logs this once per process; later refusals log at debug.",
        "Fix the plane to judge fewer names, or to remember an answer instead of asking again for the same destination. A plane that stays inside 64 lookups a second never sees this.";

    PLANE_RETIRED_WORD in busbar_contract::diagnostic;
    PLANE_RUN_LIFETIME_INVALID in busbar_contract::diagnostic;

    /// J1b (INTERFACE-MOVE 15:36): a plane's RUN_USAGE statement was not taken; every miss is this one outcome.
    RUN_STATEMENT_REFUSED = 7117, Plane, Actionable, "run-statement-refused", "1.6.0", false,
        "A plane's final-usage statement for a run was refused (nothing is billed for it)",
        "A plane stated a run's final usage (RUN_USAGE) and core did not take it. Every miss is one outcome, whatever the cause: the request has no verified principal (anonymous, delegated or none), the run is unknown, belongs to another instance or another principal, is settled or has expired, or the build does not take run statements at all. Nothing is billed, settled or written for it, and the plane is told nothing of which. busbar counts each refused statement per plane instance and logs this code with the instance name at most once a minute per instance, with the count of statements it held; the log never carries the run text.",
        "None if it is rare. A plane states a run's final usage once, with the reference its own WORK_OPEN answered, on a request whose caller is the principal that opened the run, while the run is live. Repeated refusals mean the plane states runs it did not open, states them for the wrong caller or twice, or states them after they settled: check the plane's run bookkeeping. On a build that does not take run statements, every one is refused by design.";

    /// DATA-PUSH-HELD-TARGET: A data unit's plane stated a push with its own address (the session is refused).
    PUSH_URL_ON_DATA_UNIT = 7120, Plane, Actionable, "push-url-on-data-unit", "1.6.0", false,
        "A data unit's plane stated a push with its own address (the session is refused)",
        "A push that names its own address, method or headers is driven only on a verified caller's unit. A data unit (a public callback among them) may push only to a held target a verified caller set, naming its reference and task (DATA-PUSH-HELD-TARGET). Core refused the plane's answer and dropped the session; nothing was delivered.",
        "Update the plane: a callback it serves pushes to the held target (PUSH_TARGET at the caller's set, then the held PUSH). The caller's address and credential stay in core's custody.";

    /// DATA-PUSH-HELD-TARGET: A held push named a target reference this node does not hold (refused).
    PUSH_HELD_REF_REFUSED = 7121, Plane, Actionable, "push-held-ref-refused", "1.6.0", false,
        "A held push named a target reference this node does not hold (refused)",
        "A data unit's held push named a reference that is unknown here, expired, malformed or another instance's; all are answered alike, so a reference cannot be probed. A reference another node set only minutes ago may not be learned yet (the cold path reloads held targets every 30 seconds): the plane answers it as retryable. Reported at most once a minute per instance, with the count of repeats.",
        "None if it is rare. Repeated refusals mean a caller or a public callback presents references that were never set or have expired: check the plane's push configuration lifecycle.";

    /// DATA-PUSH-HELD-TARGET: A held push named a task its target was not set for (refused).
    PUSH_HELD_TASK_MISMATCH = 7122, Plane, Actionable, "push-held-task-mismatch", "1.6.0", false,
        "A held push named a task its target was not set for (refused)",
        "A data unit's held push named a held target's reference with another task than the one the verified caller set it for. Nothing is delivered. Reported at most once a minute per instance, with the count of repeats.",
        "Investigate the plane: a reference and its task travel together. A mismatch from an outside caller is a probe and is refused.";

    /// DATA-PUSH-HELD-TARGET: A push target or held push is over its bound (refused).
    PUSH_HELD_OVER_BOUND = 7123, Plane, Actionable, "push-held-over-bound", "1.6.0", false,
        "A push target or held push is over its bound (refused)",
        "A SET would hold more live push targets than a subject (64) or an instance (4096) may, or a held push exceeded its reference's rate (60 a minute), its body cap (64 KiB) or its target's waiting bodies. Nothing more is taken until the bound frees. Reported at most once a minute per instance, with the count of repeats.",
        "None if it is rare. A flood on one reference is a replayed callback token: rotate the caller's push configuration.";

    /// DATA-PUSH-HELD-TARGET: A push target's subject has no standing (refused, or its targets removed).
    PUSH_TARGET_NOT_STANDING = 7124, Plane, Actionable, "push-target-not-standing", "1.6.0", false,
        "A push target's subject has no standing (refused, or its targets removed)",
        "A SET came from a caller without a verified, standing subject, or a held target's subject was revoked, disabled or erased: it delivers nothing and every target it set is removed (one audit row each). Reported at most once a minute per instance, with the count of repeats.",
        "None: a subject that no longer stands has no deliveries. If it should stand, restore its key and have the caller set its push configuration again.";

    /// DATA-PUSH-HELD-TARGET: A push target could not be set (its address, records or custody refused it).
    PUSH_TARGET_REFUSED = 7125, Plane, Actionable, "push-target-refused", "1.6.0", false,
        "A push target could not be set (its address, records or custody refused it)",
        "A verified caller's SET named an address core does not deliver to (not https, with userinfo, or refused by the destination guard), malformed records or a zero expiry, or the node could not keep it (no signing key to seal the credential under, or the store did not take it). Nothing is held. Reported at most once a minute per instance, with the count of repeats.",
        "Use an https address without userinfo that the destination rules allow. Without auth.signing_key no push target can be held: set it on every node that shares the store.";

    TRUST_VERIFY_REFUSED_ON_DRIFT = 7097, Plane, BenignRecurring, "trust-verify-refused-on-drift", "1.6.0", true,
        "Verify-on-call refused a call because the upstream's advertised surface drifted — RETIRED",
        "RETIRED. Nothing emits this code: the verify-on-call gate that refused a drifted call is deleted (Q128 p8#3); a registration whose upstream drifted is demoted by the trust book.",
        "Nothing emits this code.";

    TRUST_VERIFY_UNREACHABLE = 7098, Plane, Actionable, "trust-verify-unreachable", "1.6.0", true,
        "Verify-on-call could not reach an upstream to re-verify, and refused fail-closed — RETIRED",
        "RETIRED. Nothing emits this code: the verify-on-call gate that re-fetched a stale observation is deleted (Q128 p8#3).",
        "Nothing emits this code.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    PLANE_TASK_ABANDON_UNRECORDED = 7099, Plane, Actionable, "plane-task-abandon-unrecorded", "1.6.0", true,
        "Abandoned plane task could not be transitioned to canceled (durable store write failed) — RETIRED",
        "RETIRED. Nothing emits this code: the engine keeps no plane task store.",
        "Nothing emits this code.";

    /// A scope authorization check named a scope kind the calling plane did not declare.
    ENTITLEMENT_UNDECLARED_SCOPE_KIND = 8021, Governance, BenignRecurring, "entitlement-undeclared-scope-kind", "1.6.0", false,
        "An entitlement check named a scope kind its plane did not declare",
        "A plane asked whether the unit's principal is entitled to a target whose scope kind is not among the scope kinds the plane's tail declares. The kernel denies access without consulting the principal's grants.",
        "Declare the scope kind in the plane's tail, or correct the target the plane asks about.";

    ADMIN_STORE_OPERATION_FAILED = 1006, Durability, Actionable, "admin-store-operation-failed", "1.6.0", false,
        "Admin store operation failed (store detail logged server-side)",
        "An admin API CRUD or read operation against the governance/durable store (or, for a plugin install or removal, the plugins directory) returned an error. busbar answers the admin request with a generic 500, except where the outcome is known: when the Store could not read a key's credential index or record an Idempotency-Key, nothing was done and the answer is a retryable 503 `unavailable`; when a key mint committed but its cache reconciliation failed, the answer is 409 `mutation_applied` with no secret; when the Store did not keep an Idempotency-Key's outcome, the answer already sent stands and a retry is refused as in flight until the claim lapses. The store's own error (which may embed SQL fragments or backend paths) is logged server-side only — the response body carries no store internals. The `operation` field names which call failed.",
        "Investigate the durable/governance store's health and reachability for the named operation. A transient store hiccup self-heals on retry; sustained failures mean the store backend is unhealthy and admin mutations/reads cannot complete.";

    ADMIN_STORE_TASK_JOIN_FAILED = 1007, Durability, Actionable, "admin-store-task-join-failed", "1.6.0", false,
        "Admin blocking task failed to join (cancelled or panicked)",
        "An admin operation ran on a `spawn_blocking` task that failed to join — the blocking closure was cancelled or panicked — so busbar maps it to a generic 500 rather than let a JoinError propagate as an unwrap on the request path. The task is a key store call, a config read, prepare or validation, a plugin catalog scan, inspection or schema read, or the OpenAPI document build; the `operation` field names which. These closures do not panic in normal operation.",
        "Investigate the logged operation (and, for a store call, the store backend) — a panic in a blocking admin task is a bug or a resource failure. Capture the error and file a bug if it recurs; the request was safely failed, not mis-served.";

    GROUP_DELETE_KEY_READ_FAILED = 1008, Durability, Actionable, "group-delete-key-read-failed", "1.6.0", false,
        "Group delete could not read keys to check bindings (admin 500)",
        "Deleting a group requires a full key scan to count how many keys are still bound to it, and that store read failed, so busbar answers the admin delete with a generic 500 rather than delete a group with unknown live bindings. No group state was changed.",
        "Investigate the governance store's reachability — the key scan could not complete. Retry the delete once the store is healthy; a transient read error self-heals.";

    /// RETIRED in 1.6.0: nothing emits it. The admin /usage read is async; no blocking task backs it.
    USAGE_BLOCKING_TASK_JOIN_FAILED = 1009, Durability, Actionable, "usage-blocking-task-join-failed", "1.6.0", true,
        "Admin /usage blocking task failed to join (cancelled or panicked) — RETIRED",
        "RETIRED. Nothing emits this code: the admin /usage read runs on the async path with no `spawn_blocking` task, so there is no task join that can fail. A store error returned by the read itself still reports as BUSBAR-1006.",
        "Nothing emits this code. See BUSBAR-1006.";

    ADMIN_AUTH_CHAIN_EMPTY = 4026, Auth, Actionable, "admin-auth-chain-empty", "1.6.0", false,
        "admin_auth chain is EMPTY (it identifies no one; 1.6.0 has no open admin posture)",
        "An EMPTY admin_auth chain was seen. 1.6.0 has no anonymous admin posture: an empty chain identifies no one, so it admits no admin request and earns no scope. Boot and `busbar --validate` refuse `auth.admin_auth: []`, and the live `PUT /api/v1/admin/admin-auth` refuses an empty chain.",
        "Delete the auth.admin_auth line to use the default chain `[<operator>, keys]`, where `<operator>` is the name of your identity-providers entry for the first-party plugin that states the operator credential (its `module:` is the name that plugin's own documentation gives). Give that entry `settings: {sha256: \"<digest>\"}`, where `<digest>` is the SHA-256 of your operator bearer secret as 64 lower-case hex characters. To mint a token and its digest: `token=$(openssl rand -base64 32); printf %s \"$token\" | openssl dgst -sha256 -r | cut -d' ' -f1`. Keep the token as a secret and send it as `Authorization: Bearer` followed by the token. Or list the admin providers you use in auth.admin_auth.";

    ADMIN_CREATEKEY_MALFORMED_BODY = 4027, Auth, BenignRecurring, "admin-createkey-malformed-body", "1.6.0", false,
        "create_key request body failed to parse (client 400)",
        "A create_key request body did not parse as valid JSON, so busbar returns a generic 400. The body carries secrets (an AWS secret_access_key, the bearer being minted), so only its byte length is logged, never the raw error or an input fragment. This is a CLIENT-side bad request, not an operator problem, so it is emitted at debug.",
        "None — self-heals; the client must send well-formed JSON. Persistent volume from one caller indicates a broken client worth fixing, but it is not a busbar fault.";

    /// RETIRED in 1.6.0: nothing emits it. create_key does not check `allowed_<root term>` names against the configured member sets.
    CREATEKEY_UNKNOWN_POOL = 4028, Auth, BenignRecurring, "createkey-unknown-pool", "1.6.0", true,
        "create_key allowed_<root term> names an unconfigured member set (key still created) — RETIRED",
        "RETIRED. Nothing emits this code: create_key stores each `allowed_<root term>` name as given and does not look it up among the configured member sets, so a name that matches no set is not reported. It grants nothing until a member set of that name exists.",
        "Nothing emits this code. Check the key's `allowed_<root term>` grant against the member sets a plane serves when a key is refused a set it should reach.";

    ADMIN_UPDATEKEY_MALFORMED_BODY = 4029, Auth, BenignRecurring, "admin-updatekey-malformed-body", "1.6.0", false,
        "update_key request body failed to parse (client 400)",
        "An update_key request body did not parse as valid JSON, so busbar returns a generic 400, logging only the body's byte length (never the raw serde error or an input fragment). Mirror of BUSBAR-4027 for the update path. This is a CLIENT-side bad request, so it is emitted at debug.",
        "None — self-heals; the client must send well-formed JSON. Persistent volume from one caller indicates a broken client worth fixing.";

    SELF_MINT_HELD = 4043, Auth, BenignRecurring, "self-mint-held", "1.6.0", false,
        "Self-serve sign-in or refresh refused: the subject's key is on hold",
        "A self-serve sign-in (POST /auth/token or the hosted login) or a Refresh was refused because the subject's key is on hold: an administrator disabled it, an administrator revoked it, it was issued through a different identity provider, or the subject itself is held by a principal transition. Nothing is written: the key is not re-enabled, no sibling key is minted, and its old tokens stay dead. The caller gets a 403 that names the reason, and the admin audit log records `self_serve.mint` as `rejected` on `key:<id>#<reason>` (or `subject:<subject>#on_hold`). This is a client-side state, so it is emitted at debug.",
        "Nothing, if the hold is intended. To let the user back in: for a disabled key, PATCH /api/v1/admin/keys/{id} with `enabled: true` (the same key comes back and its earlier tokens work again). For a revoked key, or a key issued through another provider, DELETE /api/v1/admin/keys/{id}: the next sign-in issues a new key with a new id, and every old token stays dead. A revoked key is never re-enabled.";

    REVOKED_KEY_REENABLE_REFUSED = 4044, Auth, BenignRecurring, "revoked-key-reenable-refused", "1.6.0", false,
        "Admin request to re-enable a revoked key refused (revoked is terminal)",
        "A PATCH /api/v1/admin/keys/{id} asked for `enabled: true` on a revoked key. Revoked is terminal: no admin request, sign-in or refresh ever re-enables a revoked key. The request is answered 409 `conflict` with this code, nothing is written, and the admin audit log records `key.patch` as `rejected`. This is a client-side request, so it is emitted at debug.",
        "Leave the key revoked. To give a self-serve user a working key again, DELETE the revoked key: their next sign-in issues a new key with a new id. For an admin-minted key, mint a new one.";

    /// A member's breaker made a fresh Closed→Open trip on the native egress walk (any plane's upstream target).
    PLANE_BREAKER_TRIPPED = 5038, Proxy, Actionable, "plane-breaker-tripped", "1.6.0", false,
        "Plane breaker tripped (upstream target failing; dispatches fast-fail)",
        "A plane target's circuit breaker (a member: an upstream target a plane routes to) transitioned Closed→Open because the upstream target is failing, so further dispatches to it in that member set fast-fail or fail over until the half-open probe recovers it. The line names the member set and the target, so the operator learns WHICH server is down. Emitted once per logical trip, not per failure.",
        "Investigate the named plane target's health (the upstream it fronts). Traffic to it fast-fails until the breaker's half-open probe finds it healthy again.";

    /// A member answered a definitive auth/billing failure and its breaker went hard-down.
    PLANE_BREAKER_HARD_DOWN = 5039, Proxy, Actionable, "plane-breaker-hard-down", "1.6.0", false,
        "Plane breaker tripped hard-down (definitive auth/billing failure; sticky cooldown)",
        "A plane target (a member: an upstream target a plane routes to) answered a DEFINITIVE failure (auth/billing) on busbar's own credential, so busbar trips its breaker hard-down in every member set: dispatches fast-fail for a sticky cooldown rather than keep retrying a target that will keep rejecting. Emitted once per logical hard-down (the target was Closed), naming the member set and target; a caller's own rejected credential never trips it.",
        "Fix the named target's credentials or billing/quota with its provider — a hard-down is a definitive rejection, not a transient blip. It recovers via the half-open probe once the underlying auth/billing fault is resolved.";

    LANE_HARD_DOWN_ALL_CELLS = 5040, Proxy, Actionable, "lane-hard-down-all-cells", "1.6.0", false,
        "Lane hard-down across all cells (sticky cooldown; recovers via half-open probe)",
        "A lane was recorded hard-down across ALL its per-member-set cells at once (the all-cells variant of BUSBAR-5026) — every member set's view of the lane is tripped Open with a sticky cooldown. The lane is RECOVERABLE via the half-open probe (it is not marked dead), so it re-admits once a probe succeeds.",
        "Investigate the named upstream lane's health — a hard-down across all cells means a definitive lane-wide fault. Traffic fails over automatically; the lane recovers via the half-open probe once the upstream is healthy.";

    /// RETIRED before 1.6.0 shipped: the kernel's own breaker state machine that raised this code is deleted and the kernel runs on the one breaker, which logs nothing. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    BREAKER_UNEXPECTED_STATE_CLASSIFY = 5041, Proxy, Actionable, "breaker-unexpected-state-classify", "1.6.0", true,
        "Unexpected breaker state on classify (fail-safe: deny admission) — RETIRED",
        "RETIRED. Nothing emits this code. It reported a breaker classify path that read an invalid cell state and denied admission rather than panic.",
        "Nothing emits this code. The one breaker keeps its cell state behind a lock and answers an unreachable encoding silently, with the same fail-safe result.";

    /// RETIRED before 1.6.0 shipped: the kernel's own breaker state machine that raised this code is deleted and the kernel runs on the one breaker, which logs nothing. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    BREAKER_UNEXPECTED_STATE_PROBE = 5042, Proxy, Actionable, "breaker-unexpected-state-probe", "1.6.0", true,
        "Unexpected breaker state on probe acquisition (fail-safe: refuse) — RETIRED",
        "RETIRED. Nothing emits this code. It reported a breaker probe acquisition that read an invalid cell state and refused the probe rather than panic.",
        "Nothing emits this code. The one breaker keeps its cell state behind a lock and answers an unreachable encoding silently, with the same fail-safe result.";

    /// RETIRED before 1.6.0 shipped: the kernel's own breaker state machine that raised this code is deleted and the kernel runs on the one breaker, which logs nothing. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    BREAKER_UNEXPECTED_STATE_READ = 5043, Proxy, Actionable, "breaker-unexpected-state-read", "1.6.0", true,
        "Unexpected breaker state on state read (reporting Closed) — RETIRED",
        "RETIRED. Nothing emits this code. It reported a breaker state read that found an invalid encoding and reported Closed rather than panic.",
        "Nothing emits this code. The one breaker keeps its cell state behind a lock and answers an unreachable encoding silently, with the same fail-safe result.";

    /// RETIRED before 1.6.0 shipped: the kernel's own breaker state machine that raised this code is deleted and the kernel runs on the one breaker, which logs nothing. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    BREAKER_UNEXPECTED_STATE_RECORD_FAILURE = 5044, Proxy, Actionable, "breaker-unexpected-state-record-failure", "1.6.0", true,
        "Unexpected breaker state in record_failure (no-op) — RETIRED",
        "RETIRED. Nothing emits this code. It reported a breaker failure-recording path that read an invalid cell state and did nothing rather than panic.",
        "Nothing emits this code. The one breaker keeps its cell state behind a lock and answers an unreachable encoding silently, with the same fail-safe result.";

    PLUGINS_DIR_FINGERPRINT_FAILED = 6004, Plugins, BenignRecurring, "plugins-dir-fingerprint-failed", "1.6.0", false,
        "Cannot fingerprint the plugins dir (bypassing the catalog cache)",
        "A real I/O error (not a missing directory) meant the plugins directory could not be fingerprinted, so its content-hash freshness signal cannot be trusted and busbar bypasses the catalog cache for this read, falling through to the real scan. Self-healing: it clears once the directory is readable. Warned once on entry to the failing state; recurrence logs at debug.",
        "Investigate the plugins directory's readability (permissions, a stale/hung mount). The catalog read still works via the direct scan; the cache re-engages once the directory fingerprints cleanly again.";

    PLUGIN_CATALOG_SCAN_GATE_TIMEOUT = 6005, Plugins, Actionable, "plugin-catalog-scan-gate-timeout", "1.6.0", false,
        "Plugin catalog scan gate not acquired within the wait bound (retryable 503)",
        "A plugin catalog scan could not acquire the scan gate within its bounded wait, which signals a PRIOR scan is not returning — typically a stale or hung plugins_dir mount. busbar answers with a retryable Unavailable (503) rather than hang this request behind the wedged scan.",
        "Investigate the plugins_dir mount — a hung scan usually means the directory's filesystem is stalled (e.g. an unresponsive network mount). Resolve the mount; the gate frees once the prior scan returns or is unwedged.";

    /// RETIRED in 1.6.0: nothing emits it. A failed catalog worker join answers 500 as BUSBAR-1007.
    PLUGIN_CATALOG_BLOCKING_TASK_FAILED = 6006, Plugins, Actionable, "plugin-catalog-blocking-task-failed", "1.6.0", true,
        "Plugin catalog blocking task failed to join (fail-soft to the compiled-in row) — RETIRED",
        "RETIRED. Nothing emits this code: the admin plugin catalog no longer fails soft to a compiled-in row. Its scan runs on a blocking worker under the scan gate, and a worker that fails to join answers the read with a 500 and reports as BUSBAR-1007 (operation `plugins.list`).",
        "Nothing emits this code. See BUSBAR-1007.";

    PLUGIN_ROLLBACK_PIN_PERSIST_FAILED = 6007, Plugins, Actionable, "plugin-rollback-pin-persist-failed", "1.6.0", false,
        "Plugin rollback could not persist the version pin (nothing swapped, fail-closed)",
        "A plugin rollback tried to persist the lowered version pin to the config overlay and the write failed, so busbar FAILS CLOSED and swaps nothing — the running engine still serves the current plugin. Persisting the pin is the whole point of the rollback: a swallowed failure would swap the live engine while disk still carried the rolled-forward state, so a restart would silently re-upgrade.",
        "Investigate the config overlay's writability (the log names the plugin). Fix the overlay path/permissions and re-issue the rollback; nothing was changed, so it is safe to retry.";

    PLUGIN_ROLLBACK_REVERT_FAILED = 6008, Plugins, Actionable, "plugin-rollback-revert-failed", "1.6.0", false,
        "Plugin rollback rebuild failed AND reverting the version pin failed (disk out of sync)",
        "A plugin rollback's rebuild failed AFTER the lowered pin was persisted, and the compensating revert of that pin ALSO failed, so disk now carries the rolled-forward pin while the running engine still serves the prior plugin. A restart would honor the stale on-disk pin and contradict the running engine. Loud because disk and the live engine now disagree.",
        "Fix the config overlay so the version pin matches the plugin the running engine serves BEFORE restarting (the log names the plugin and both errors). Until then a restart would come up in a state the running engine rejected.";

    /// `--print-metadata-blocklist` could not read/parse config, so it printed the built-in denylist only.
    CLI_METADATA_BLOCKLIST_CONFIG_UNREADABLE = 3014, Config, Actionable, "cli-metadata-blocklist-config-unreadable", "1.6.0", false,
        "--print-metadata-blocklist printed the built-in denylist only (config unreadable)",
        "`busbar --print-metadata-blocklist` could not parse or env-interpolate config.yaml, so it printed the HARDCODED cloud-metadata denylist ALONE and skipped the operator's `security.blocked_metadata_hosts` additions. The list shown is therefore INCOMPLETE — it omits whatever the config would have added — even though the running gateway (once it boots on a valid config) would enforce the full union.",
        "Run `busbar` (or `busbar --validate`) normally to see the precise parse/interpolation error, fix config.yaml, then re-run the flag to see the full effective denylist. The error itself is not echoed here because it could quote a config value.";

    /// `--validate` found config.yaml/providers.yaml invalid (load, resolve, semantic, or secret phase).
    CLI_VALIDATE_CONFIG_INVALID = 3015, Config, Actionable, "cli-validate-config-invalid", "1.6.0", false,
        "--validate rejected the config (load, resolve, semantic, or secret-resolution failure)",
        "`busbar --validate` ran the exact load → resolve → semantic-validate → strict-secret pipeline boot runs and the config did NOT pass at one of those phases, so it exits non-zero. Because `--validate` mirrors boot, this same config would fail to boot the gateway. The specific phase and offending entries are printed alongside this code.",
        "Fix the reported errors in config.yaml / providers.yaml (a parse/structure error, a cross-reference the resolver rejected, a semantic-validation failure, or an unset required secret) and re-run `--validate` until it reports `ok`.";

    /// `--list-plugins` refused: the config file exists but could not be read, parsed or env-substituted (no inventory against the default plugins block).
    CLI_LIST_PLUGINS_CONFIG_UNREADABLE = 3016, Config, Actionable, "cli-list-plugins-config-unreadable", "1.6.0", false,
        "--list-plugins refused a config that exists but is not readable",
        "`busbar --list-plugins` found a config file at the resolved path that could not be read, parsed or env-substituted, so it refuses (exit 1) rather than inventory the DEFAULT `plugins:` block (default dir and trust policy), which would describe a directory other than the one the deployment configures. The default block is used only when no config file exists at that path (a bare inventory).",
        "Fix config.yaml so it parses (run `busbar --validate` to see the error) and re-run `--list-plugins`, or point `--config` at the right file.";

    /// GET /config/settings read the overlay while unreadable/corrupt and reported NO root overrides.
    CONFIG_SETTINGS_OVERLAY_UNREADABLE = 3017, Config, Actionable, "config-settings-overlay-unreadable", "1.6.0", false,
        "Config-settings read found the overlay unreadable/corrupt (reported no root overrides)",
        "A `GET /config/settings` read found the persisted config overlay present but unreadable/corrupt, so it returned an EMPTY set of root overrides. Nothing is mutated, but the response cannot be distinguished from a genuine \"no overrides set\" — the operator's stored single-value overrides may exist on disk yet be absent from this answer.",
        "Preserve a copy of the existing Store overlay, then repair it or recover a known-good backup to restore durable reads. Remove it only deliberately after reconciling the lost overrides and deletion tombstones against config.yaml: removal can resurrect deleted hooks or groups (see BUSBAR-3003). Until recovery, this endpoint under-reports the stored root settings.";

    /// GET /config/settings read the overlay written by a NEWER busbar and reported NO root overrides.
    CONFIG_SETTINGS_OVERLAY_VERSION_TOO_NEW = 3018, Config, Actionable, "config-settings-overlay-version-too-new", "1.6.0", false,
        "Config-settings read found a newer-busbar overlay (reported no root overrides)",
        "A `GET /config/settings` read found the config overlay was written by a NEWER busbar than this binary, so — rather than misrepresent fields it cannot parse — it returned an EMPTY set of root overrides. The response cannot be distinguished from a genuine \"no overrides set\", so stored overrides may exist yet be absent from this answer.",
        "Read config settings from a busbar at least as new as the one that wrote the overlay, or roll the overlay back to a version this binary understands (see BUSBAR-3006 for the boot-time counterpart).";

    /// RETIRED in 1.6.0: nothing emits it. GET /config/settings reads the Store overlay on the async path.
    CONFIG_SETTINGS_READ_TASK_JOIN_FAILED = 3019, Config, Actionable, "config-settings-read-task-join-failed", "1.6.0", true,
        "Config-settings overlay read task failed to join (500 rather than a fabricated 200) — RETIRED",
        "RETIRED. Nothing emits this code: `GET /config/settings` reads the Store overlay on the async path with no `spawn_blocking` task, so there is no task join that can fail. An overlay that is unreadable or from a newer busbar when the settings are read reports as BUSBAR-3017 or BUSBAR-3018.",
        "Nothing emits this code. See BUSBAR-3017.";

    /// RETIRED in 1.6.0: `allow_all_metadata` is refused (BUSBAR-3136), so the cloud-metadata guard is never off.
    METADATA_PROTECTION_DISABLED = 5045, Proxy, Actionable, "metadata-protection-disabled", "1.6.0", true,
        "Cloud-metadata SSRF protection DISABLED (allow_all_metadata is set) — RETIRED",
        "RETIRED. Nothing emits this code: 1.6.0 refuses `security.allow_all_metadata` at startup (BUSBAR-3136), and cloud metadata is refused for every outbound connection, so the guard can no longer be disabled.",
        "Nothing emits this code. See BUSBAR-3136.";

    /// A unit the provider answered settled without billing its final stated usage. Money: reconcile.
    PLANE_USAGE_UNREAD = 5046, Proxy, Actionable, "plane-usage-unread", "1.6.0", false,
        "Provider usage not read (a unit settled without billing its final stated usage)",
        "A unit the provider answered settled without billing its final stated usage; `reason` names the ReasonCode that ended it (deadline, drain/reload, unpriced, over-budget, far cut, body cap, plane fault, destination unreachable, client gone before fold). The unit's ledger line bills the last usage report busbar accepted, and its terminal checkpoint record carries the same `unread` reason. Emitted once per affected unit, with an audit row under the same slug.",
        "Reconcile the line against the provider's usage report: the provider may have charged more than the line bills.";

    /// A member set's ordering policy made no choice while no member has a known routing cost; the walk is SWRR. Warn-once per policy@set.
    ROUTING_POLICY_ABSTAINED_UNPRICED = 5050, Proxy, Actionable, "routing-policy-abstained-unpriced", "1.6.0", false,
        "Routing policy made no choice and no member has a known routing cost",
        "The member set's ordering policy made no choice and no member has a known routing cost; the set uses weighted round-robin. Gates never report this. Warned once per policy and member set until the policy orders that set again.",
        "If the policy ranks by cost, price every member's lane in rate_card; a named hook also needs `signals: [candidate_route_cost]`.";

    /// `--validate`'s plugin pre-flight (the exact pipeline boot runs) failed. Plugin-trust subject.
    CLI_VALIDATE_PLUGIN_PREFLIGHT_FAILED = 6009, Plugins, Actionable, "cli-validate-plugin-preflight-failed", "1.6.0", false,
        "--validate plugin pre-flight failed (structure, trust, conflict, or store resolution)",
        "`busbar --validate` ran the same plugin pre-flight boot runs — consistency, trust-policy resolution, the three-phase scan of every tarball (structural → trust → conflict), and store resolution — and it FAILED. Because this is the boot pipeline (manifest-only, no dlopen), the same plugin set would fail the plugin half of boot.",
        "Fix the reported plugin problem: a malformed manifest, a signature/trust-policy rejection, an ABI-floor or version-floor violation, a name/alias conflict, or a `store.module` that names no installed store plugin (the published binary bundles the memory store; durable store backends are external plugins of kind `store`, selected by their installed name). Re-run `--validate` until it reports `ok`.";

    /// `--list-plugins` could not build a trust policy from `plugins.trust` — the config is invalid.
    CLI_LIST_PLUGINS_TRUST_INVALID = 6010, Plugins, Actionable, "cli-list-plugins-trust-invalid", "1.6.0", false,
        "--list-plugins could not build a trust policy (plugins.trust is invalid)",
        "`busbar --list-plugins` could not compile a trust policy from the `plugins.trust` block (e.g. an unparsable trust anchor or a malformed policy), so it cannot compute per-tarball signature verdicts and exits non-zero. The running gateway would reject this same `plugins.trust` at boot.",
        "Fix the `plugins.trust` block (the logged error names the problem), then re-run `--list-plugins` or `--validate`.";

    /// RETIRED in 1.6.0: nothing emits it. The first-party floor is Store-only; no data-directory file.
    PLUGIN_FIRSTPARTY_FLOOR_UNREADABLE = 6011, Plugins, Actionable, "plugin-firstparty-floor-unreadable", "1.6.0", true,
        "First-party anti-downgrade floor unreadable (booting with NO first-party floor) — RETIRED",
        "RETIRED. Nothing emits this code: the automatic first-party anti-downgrade floor belongs to the configured Store, keyed by host and canonical plugin name, and busbar never reads or writes a `plugin-highwater.json` file, even with `BUSBAR_DATA_DIR` set, so there is no file that can be unreadable.",
        "Nothing emits this code. A durable Store keeps the first-party floor across restarts; an ephemeral memory Store loses it on restart.";

    /// RETIRED in 1.6.0: nothing emits it. The first-party floor is raised in the Store, never a file.
    PLUGIN_FIRSTPARTY_FLOOR_UNWRITABLE = 6012, Plugins, Actionable, "plugin-firstparty-floor-unwritable", "1.6.0", true,
        "First-party anti-downgrade floor could not be persisted (it will not survive a restart) — RETIRED",
        "RETIRED. Nothing emits this code: busbar raises the automatic first-party anti-downgrade floor atomically in the configured Store, never in the data directory, so there is no file write that can fail.",
        "Nothing emits this code. A durable Store keeps the first-party floor across restarts; an ephemeral memory Store loses it on restart.";

    /// Plugin-supplied text over its cap was cut. Fields and caps: a hook reject message (`reject_message`, 300), a metric `help` (`metric_help`, 200), `label` (`metric_label`, 64), `unit` (`metric_unit`, 16) or label value (`metric_label_value`, 64), and a plugin diagnostic message (`diag_message`, 300) or field value (`diag_field`, 64). The `plugin` field is the configured hook instance name for a reject or a hook status read, and the plugin module name for a metric or diagnostic a plugin reported. `busbar_plugin_text_cut_total{plugin,field}` counts over-cap values received in plugin and hook replies (counted at parse, including values in metrics later refused).
    PLUGIN_TEXT_CUT = 6013, Plugins, Actionable, "plugin-text-cut", "1.6.0", false,
        "Plugin-supplied text exceeded its cap and was cut",
        "A plugin or hook sent text longer than its documented cap: a hook reject message, a metric help, label, unit or label value, or a plugin diagnostic message or field. busbar kept the first `cap` sanitised characters exactly as 1.5.5 did, with nothing appended (for a reject whose kept text is all whitespace, clients see the default reject message instead). This warning fires once per plugin and field for the life of the process; `busbar_plugin_text_cut_total{plugin,field}` counts over-cap values received in plugin and hook replies (counted at parse, including values in metrics later refused).",
        "Shorten the named plugin's text for the named field to within the cap; the log gives the cap and the text's length after sanitising (control and format characters removed).";

    /// RETIRED: nothing emits it; the host no longer reports a refused D_ERRORS declaration (the plugin is still admitted without error codes). The number is kept so a log line from a pre-release build still resolves.
    PLUGIN_ERROR_CODES_REFUSED = 6018, Plugins, Actionable, "plugin-error-codes-refused", "1.6.0", true,
        "A plugin's error-number declaration was refused; it runs without error codes — RETIRED",
        "RETIRED. Nothing emits this code: a refused error-number declaration is no longer reported.",
        "Nothing emits this code.";

    /// F13G (SECURITY, Z2-35): a hook's REWRITE named a top-level key its plane did not declare (D_REWRITE_KEY), or was not one JSON object. Warn once per hook's fault window; counted every time.
    HOOK_REWRITE_UNDECLARED_KEY = 6021, Plugins, Actionable, "hook-rewrite-undeclared-key", "1.6.0", false,
        "A hook's rewrite named a key its plane does not accept; it was refused before the plane",
        "A hook granted `prompt: rw` answered a rewrite that is not one JSON object, or whose top-level keys are not all ones the receiving plane declares rewritable. busbar never hands such a rewrite to the plane: an undeclared key (an old key the plane no longer reads included) would otherwise be ignored while the rest applied. The rewrite is the hook's failure: its fallbacks are heard, then its `on_error` decides (`reject` refuses the request with 503; any other keeps the original request). The hook's record says it failed and modified nothing. busbar logs this code with the hook's name, never the rewrite, once per hook until one of its rewrites is accepted again; `busbar_hook_rewrite_refused_total` counts every refusal.",
        "Fix the hook so its rewrite carries only the keys the plane's conversation document uses (see the plane's documentation), or upgrade a plane that does not yet declare the keys it accepts. A plane that declares none takes no rewrite.";

    /// A FIPS-mode engine loaded a plugin whose FIPS compliance is either known non-FIPS or unverified under default `fips_strict: false`.
    PLUGIN_FIPS_NONCOMPLIANT = 6022, Plugins, Actionable, "plugin-fips-noncompliant", "1.6.0", false,
        "Plugin loaded under FIPS without verified FIPS compliance",
        "The busbar engine is running with a FIPS-validated crypto backend and loaded a plugin classified as `known_non_fips` (a store or native plugin built with non-FIPS client authentication or cryptography) or `unverified` (a third-party plugin, unsigned artifact, or first-party release without a matching FIPS gate attestation). By default (`plugins.trust.fips_strict: false`), the engine loads the plugin with this compliance callout in boot logs, `--validate`, `/api/v1/admin/info`, `/api/v1/admin/plugins`, and a `plugin.fips.non_compliant` audit record so operators can review the boundary.",
        "If strict FIPS-only enforcement is required, set `plugins.trust.fips_strict: true` to refuse non-FIPS and unverified plugins, or replace the artifact with a FIPS-attested busbar release.";

    PLUGIN_ERROR_NUMBER_UNDECLARED in busbar_contract::diagnostic;
    PLUGIN_SETTLED_HOST_REFUSED in busbar_contract::diagnostic;

    /// A group `/usage` read could not derive a bucket's usage from the governance store. Read-path fault.
    GROUP_USAGE_READ_FAILED = 8018, Governance, Actionable, "group-usage-read-failed", "1.6.0", false,
        "Group usage read failed (could not derive a bucket's usage from the governance store)",
        "An admin group `/usage` read could not derive a bucket's usage from the governance store (a store read error while computing enforcement-matched spend), so the request returns 500 rather than a partial or understated usage view. No governance state is mutated; the read simply could not complete for the named group/bucket.",
        "Investigate the governance store's health for the logged group and bucket (reachability, the underlying store error). The condition is a read-path fault; usage reads recover once the store answers.";

    /// A boot-time fatal error: the binary printed a one-line reason and exited non-zero (`die`).
    BOOT_FATAL_ERROR = 9007, Boot, Fatal, "boot-fatal-error", "1.6.0", false,
        "Boot refused (fatal misconfiguration or startup error; process exits non-zero)",
        "The binary hit a fatal startup condition — a misconfiguration or other boot-time failure the process cannot serve past — so it printed a single-line reason to stderr and exited non-zero rather than a Rust panic backtrace. The specific reason is printed alongside this code. This is a deliberate refusal, not a crash.",
        "Read the printed reason, fix the underlying config/environment problem, and restart. `busbar --validate` reproduces most boot refusals without binding a listener.";

    /// RETIRED before 1.6.0 shipped: the worker count is no longer a setting, so nothing emits it.
    WORKER_THREADS_INVALID = 9008, Boot, Actionable, "worker-threads-invalid", "1.6.0", true,
        "Configured worker-thread count is invalid — RETIRED",
        "RETIRED. Nothing emits this code. An `advanced.worker_threads` that is not a positive integer is refused when the configuration is read, naming the key. Without it, the engine runs one data worker per CPU core the process may use (its CPU affinity and container CPU limit).",
        "Nothing emits this code. Set `advanced.worker_threads` to a positive integer, or remove it to run one worker per available CPU core.";

    /// A shutdown-signal handler could not be installed; that signal will not trigger graceful drain.
    SHUTDOWN_SIGNAL_HANDLER_INSTALL_FAILED = 9009, Boot, Actionable, "shutdown-signal-handler-install-failed", "1.6.0", false,
        "Shutdown-signal handler not installed (that signal won't trigger graceful drain)",
        "A graceful-shutdown signal handler (SIGINT/ctrl_c, SIGTERM on unix, or CTRL_BREAK/CTRL_CLOSE/CTRL_SHUTDOWN on Windows) failed to register. busbar fails soft — that one branch parks forever so the others still trigger the drain — but a stop delivered ONLY via the failed signal will kill the process without draining in-flight requests.",
        "Investigate the logged registration error (an unusual sandbox or signal-handling environment). Other shutdown signals still drain; if the affected signal is your deployment's stop path, restart in an environment where it can register.";

    /// RETIRED in 1.6.0: nothing emits it. busbar runs no idle-purge fallback helper.
    JEMALLOC_IDLE_PURGE_FALLBACK_UNAVAILABLE = 9010, Boot, Actionable, "jemalloc-idle-purge-fallback-unavailable", "1.6.0", true,
        "jemalloc idle-purge fallback unavailable (idle RSS may not return to the OS) — RETIRED",
        "RETIRED. Nothing emits this code: busbar starts no idle-purge helper thread on any target, so there is no helper that can fail to start. Freed memory is returned under jemalloc's own decay settings.",
        "Nothing emits this code.";

    /// `--generate-signing-key` could not obtain OS entropy to mint an ed25519 key.
    SIGNING_KEY_GENERATION_FAILED = 9011, Boot, Actionable, "signing-key-generation-failed", "1.6.0", false,
        "--generate-signing-key could not mint a key (OS entropy source unavailable)",
        "`busbar --generate-signing-key` could not mint a fresh ed25519 signing secret because the OS entropy source was unavailable, so it printed nothing and exited non-zero. No key was generated and nothing was written.",
        "Retry on a host with a working RNG (`/dev/urandom` / `getrandom`). A persistent failure points at a broken or blocked entropy source in the environment.";

    CLI_UNRECOGNIZED_ARGUMENT = 9101, Boot, Fatal, "cli-unrecognized-argument", "1.6.0", false,
        "The command line names an argument busbar does not know",
        "busbar was started with an argument that is neither a flag it accepts nor the value of one. Nothing ran; the process exited with the usage status (2).",
        "Check the spelling against `busbar --help`. Configuration is not passed on the command line: put settings in config.yaml and point busbar at it with `--config <path>`."
        => cli_unrecognized_argument(argument) "unrecognized argument '{argument}'; try 'busbar --help'",
        example "busbar --valdiate",
        detail "unrecognized argument '--valdiate'; try 'busbar --help'";

    CLI_INVALID_ARGUMENTS = 9102, Boot, Fatal, "cli-invalid-arguments", "1.6.0", false,
        "A command's arguments do not fit together",
        "A command-line command (a principal transition) was given arguments it cannot act on: a missing companion flag, a conflicting pair, or a malformed value; or a flag that takes a value (`--config`, `-c`, `--providers`, `--log`, a principal transition flag) was given none, an empty one, or another flag in its place. The text after the code names which. Nothing ran; the process exited with the usage status (2).",
        "Fix the arguments the message names; `busbar --help` lists every command with its flags."
        => cli_invalid_arguments(reason) "{reason}; try 'busbar --help'",
        example "busbar --principal-transition",
        detail "principal transition flags require explicit values; try 'busbar --help'";

    /// RETIRED in 1.6.0: nothing emits it. A flag missing its value reports as BUSBAR-9102.
    CLI_FLAG_REQUIRES_VALUE = 9103, Boot, Fatal, "cli-flag-requires-value", "1.6.0", true,
        "A command-line flag is missing its value — RETIRED",
        "RETIRED. Nothing emits this code: a flag that takes a value and was given none (such as a trailing `--config`) is refused as BUSBAR-9102, whose text names the flags (`configuration path flags require explicit values`, `--log requires a filter value`).",
        "Nothing emits this code. See BUSBAR-9102.";

    /// A plane claims bytes on a transport protocol that no installed or admitted transport provides.
    COMPOSITION_TRANSPORT_UNPROVIDED = 9201, Boot, Fatal, "composition-transport-unprovided", "1.6.0", false,
        "A plane needs a transport protocol that no installed transport provides",
        "A plane serves on a transport protocol (the admin plane serves on `http`, for example). Busbar itself provides no transport: every protocol comes from a plugin of kind `transport`, linked into the build or installed in `plugins.dir` and admitted at boot. No installed or admitted transport provides the protocol the message names, so the plane could never receive a request, and busbar refused to start rather than serve without it. This describes the deployment's installed plugins, not a fault in the binary. Nothing was served; the process exited with status 2.",
        "Install a transport plugin that provides the protocol the message names (a signed plugin of kind `transport` in `plugins.dir`), then restart. `busbar --list-plugins` lists the installed plugins and whether each one was admitted."
        => composition_transport_unprovided(plane, transport) "plane `{plane}` needs a transport of kind `transport` that provides the protocol `{transport}`, and none is installed or admitted; install a transport plugin that provides `{transport}`",
        example "busbar --config /etc/busbar/config.yaml",
        detail "plane `admin` needs a transport of kind `transport` that provides the protocol `http`, and none is installed or admitted; install a transport plugin that provides `http`";

    /// RETIRED in 1.6.0: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    MIGRATE_PATH_MISSING = 3401, Config, Fatal, "migrate-path-missing", "1.6.0", true,
        "The retired migration command was given no file to migrate — RETIRED",
        "RETIRED. Nothing emits this code: the retired migration command is gone in 1.6.0; the first boot of a 1.5.5 config migrates it in place and keeps a `config.yaml.1.5.5` backup beside it. The number is kept so an old log line still resolves to this page.",
        "Nothing emits this code. Start busbar on the 1.5.5 config.yaml; the boot migrates it. See docs/migration-1.6.md.";

    /// RETIRED in 1.6.0: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    MIGRATE_SOURCE_UNREADABLE = 3402, Config, Fatal, "migrate-source-unreadable", "1.6.0", true,
        "The retired migration command could not read the file it was given — RETIRED",
        "RETIRED. Nothing emits this code: the retired migration command is gone in 1.6.0; the first boot of a 1.5.5 config migrates it in place and keeps a `config.yaml.1.5.5` backup beside it. The number is kept so an old log line still resolves to this page.",
        "Nothing emits this code. Start busbar on the 1.5.5 config.yaml; the boot migrates it. See docs/migration-1.6.md.";

    /// RETIRED in 1.6.0: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    MIGRATE_LAUNCH_DIRECTORY = 3403, Config, Fatal, "migrate-launch-directory", "1.6.0", true,
        "The retired migration command could not resolve its working directory — RETIRED",
        "RETIRED. Nothing emits this code: the retired migration command is gone in 1.6.0; the first boot of a 1.5.5 config migrates it in place and keeps a `config.yaml.1.5.5` backup beside it. The number is kept so an old log line still resolves to this page.",
        "Nothing emits this code. Start busbar on the 1.5.5 config.yaml; the boot migrates it. See docs/migration-1.6.md.";

    /// RETIRED in 1.6.0: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    MIGRATE_FAILED = 3404, Config, Fatal, "migrate-failed", "1.6.0", true,
        "The retired migration command refused the file — RETIRED",
        "RETIRED. Nothing emits this code: the retired migration command is gone in 1.6.0; the first boot of a 1.5.5 config migrates it in place and keeps a `config.yaml.1.5.5` backup beside it. The number is kept so an old log line still resolves to this page.",
        "Nothing emits this code. Start busbar on the 1.5.5 config.yaml; the boot migrates it. See docs/migration-1.6.md.";

    /// RETIRED in 1.6.0: nothing emits it. The 1.6 migration does not carry `refresh_ttl` over to `verify_ttl`.
    MIGRATE_REFRESH_TTL_MEANING_CHANGED = 3405, Config, Actionable, "migrate-refresh-ttl-meaning-changed", "1.6.0", true,
        "Migration carried refresh_ttl over to verify_ttl, whose meaning differs — RETIRED",
        "RETIRED. Nothing emits this code: the 1.6 migration in core does not rewrite a plane registration's `refresh_ttl` into `verify_ttl`. Those settings belong to the plane that owns the registration, which reports its own settings under its own `BUSBAR-<plugin>-NNNN` codes.",
        "Nothing emits this code. Set the owning plane's settings as its own documentation describes.";

    /// RETIRED in 1.6.0: nothing emits it. A retired delegated admin scope is refused by the config parse, never widened.
    MIGRATE_ADMIN_SCOPE_WIDENED = 3406, Config, Actionable, "migrate-admin-scope-widened", "1.6.0", true,
        "Migration widened a retired delegated admin scope to full — RETIRED",
        "RETIRED. Nothing emits this code: the 1.6 migration does not widen a retired delegated admin scope to `full`. A `max_admin_scope` other than `read-only` or `full` is refused by the config parse, naming the identity source, so nothing is silently broadened.",
        "Nothing emits this code. Write `read-only` or `full` (or omit the key for the default) where the refusal names it.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    MIGRATE_EMPTY_GRANT_LIST_FLIPPED = 3407, Config, Actionable, "migrate-empty-grant-list-flipped", "1.6.0", true,
        "An empty grant list on a role binding changed meaning — RETIRED",
        "RETIRED. Nothing emits this code. Key access is deny by default: a key or role binding reaches only the kinds it is granted, and an empty or absent grant list grants nothing. The migration keeps each 1.5.5 grant list as written and writes `[\"*\"]` where 1.5.5 had no list, so no binding changes reach.",
        "Nothing emits this code. See docs/migration-1.6.md.";

    MIGRATE_UNGOVERNED_BINDING_ADDED = 3408, Config, Actionable, "migrate-ungoverned-binding-added", "1.6.0", false,
        "Migration added a binding that keeps 1.5.5's ungoverned access",
        "1.5.5 admitted a principal its identity provider recognised even when no role binding granted it anything; 1.6.0 refuses such a principal (403 `insufficient_scope`). To keep a migrated deployment serving the same callers, the migration wrote a binding for them, `\"*\": { allowed_<root term>: [\"*\"] }`: every member set, no group, no budget.",
        "Tighten the named binding (allowed_<root term>, a group with limits) or remove it to refuse those principals."
        => migrate_ungoverned_binding_added(provider, role, who, set, grant) "auth.role_bindings.{provider}.\"{role}\" was written by the migration to keep 1.5.5's access: {who} is admitted on every {set} with no budget, as 1.5.5 admitted them. Tighten it ({grant}, a group with limits) or remove it to refuse them",
        example "auth:\n  auth_chain: [<auth instance>]",
        detail "auth.role_bindings.<auth instance>.\"*\" was written by the migration to keep 1.5.5's access: every principal it identifies is admitted on every member set with no budget, as 1.5.5 admitted them. Tighten it (allowed_<root term>, a group with limits) or remove it to refuse them";

    /// RETIRED before 1.6.0 shipped: nothing captures a worker count any more, so nothing emits it.
    MIGRATE_WORKER_THREADS_IGNORED = 3409, Config, Actionable, "migrate-worker-threads-ignored", "1.6.0", true,
        "BUSBAR_WORKER_THREADS was not a positive integer and was not captured — RETIRED",
        "RETIRED. Nothing emits this code: the migration captures nothing from BUSBAR_WORKER_THREADS. It carries `advanced.worker_threads` unchanged, except a 0, which it removes and reports. A launcher that still sets the variable gets one BUSBAR-3029 line at start.",
        "Remove BUSBAR_WORKER_THREADS from the launcher when convenient.";

    /// RETIRED: core no longer judges a model's values (ARCH-E08); the plane that owns the block refuses it under its own `BUSBAR-<plugin>-NNNN` code. The number is kept so a log line that names it still resolves.
    CONFIG_MODEL_INVALID = 3102, Config, Fatal, "config-model-invalid", "1.6.0", true,
        "A model definition is invalid — RETIRED",
        "RETIRED. Core no longer emits this code: it does not judge a model's values. The plane that owns the block refuses it (an unknown provider, a `default_max_tokens`, `max_concurrent` or `max_requests` of 0, an `attempt_timeout_ms` of 0 or above the 30-year ceiling, an empty `upstream_model`, or a `context_max` two pools declare differently) and names the model and the field in its own message.",
        "Fix the model field the owning plane's message names, then run `busbar --validate`.";

    CONFIG_NAME_RESERVED_ROUTE = 3103, Config, Fatal, "config-name-reserved-route", "1.6.0", false,
        "A member, member set or provider is named after a reserved route prefix",
        "Members, member sets and providers are reachable at `/<name>/...`. The names `admin` and the native-API root are routed to the operator admin surface before any member, member set or provider route, so an entry with one of those names could never be reached by a client and would bypass its own governance.",
        "Rename the member, member set or provider the message names, and update every reference to it."
        => config_name_reserved_route(detail) "{detail}",
        example "<root term>:\n  admin:\n    members: [<member>]",
        detail "<set noun> name 'admin' is reserved: 'admin' is a built-in management prefix (the auth middleware routes /admin and /admin/* to the operator admin surface), so a <set noun> reachable via that path is unreachable to clients and bypasses per-<set noun> governance; rename it";

    CONFIG_NAME_CONFLICT = 3104, Config, Fatal, "config-name-conflict", "1.6.0", false,
        "A member set shares its name with a provider or a member",
        "Member sets, providers and members share one route namespace (`/<name>/...`), so a member set may not take the name of a provider or a member: one of the two would be unreachable.",
        "Rename the member set (or the provider or member) so every name is distinct, and update the references to it."
        => config_name_conflict(detail) "{detail}",
        example "<root term>:\n  <members key>:\n    fast: { provider: example-provider }\n  fast: { members: [fast] }",
        detail "<set noun> name 'fast' conflicts with <member noun> name 'fast'; <set nouns> and <member nouns> must have distinct names";

    CONFIG_MEMBER_SET_MEMBERS_INVALID = 3105, Config, Fatal, "config-member-set-members-invalid", "1.6.0", false,
        "A member set's member list is invalid",
        "A member set has no members, a member written as a mapping names no entry (it writes neither `name` nor the plane's own word for one member), a member's `weight` is 0, a member's `attempt_timeout_ms` is 0 or above the 30-year ceiling, or a member names a registration that is not defined (or whose provider is not). A member set with no routable member answers every request with a misleading 503.",
        "Fix the member the message names under `<root term>.<set>.members:`: name a member registered at the plane's declared member path, use a weight of at least 1 and a positive timeout, or remove the set."
        => config_member_set_members_invalid(detail) "{detail}",
        example "<root term>:\n  default:\n    members: [first, secnod]   # typo",
        detail "<set noun> 'default' references unknown <member noun> 'secnod'";

    CONFIG_MEMBER_SET_FAILOVER_INVALID = 3106, Config, Fatal, "config-member-set-failover-invalid", "1.6.0", false,
        "A member set's failover block is invalid",
        "`failover.timeout_secs` is 0 (every request would 503 before its first attempt) or above 24 hours, or `failover.exclusions` names something that is not a member of the set (so it benches nothing).",
        "Set `failover.timeout_secs` between 1 and 86400 and list only the set's own members under `failover.exclusions`."
        => config_member_set_failover_invalid(detail) "{detail}",
        example "<root term>:\n  default:\n    members: [first]\n    failover: { timeout_secs: 0 }",
        detail "<set noun> 'default' failover.timeout_secs must be >= 1; a 0 budget rejects the primary attempt before it runs (every request 503s)";

    CONFIG_MEMBER_SET_ON_EXHAUSTED_INVALID = 3107, Config, Fatal, "config-member-set-on-exhausted-invalid", "1.6.0", false,
        "A member set's on_exhausted block is invalid",
        "`on_exhausted` names a fallback member set that does not exist or the set itself, or its `queue.max_ms` is 0 or longer than the set's whole failover budget. Such a setting never engages: the set 503s exactly as if it had no fallback.",
        "Point the `on_exhausted` fallback at a different, defined member set, and keep `queue.max_ms` above 0 and at or below the failover budget (or raise `failover.timeout_secs`)."
        => config_member_set_on_exhausted_invalid(detail) "{detail}",
        example "<root term>:\n  primary:\n    members: [first]\n    on_exhausted: { fallback_<set noun>: backup }   # no such set",
        detail "<set noun> 'primary' on_exhausted references unknown fallback <set noun> 'backup'";

    CONFIG_MEMBER_SET_AFFINITY_INVALID = 3108, Config, Fatal, "config-member-set-affinity-invalid", "1.6.0", false,
        "A member set's affinity header name is invalid",
        "`affinity.header_name` must be a valid, non-empty, ASCII HTTP field-name of at most 64 characters; anything else would silently disable session affinity.",
        "Set `affinity.header_name` to a plain header name such as `x-session-id`, or remove the affinity block."
        => config_member_set_affinity_invalid(detail) "{detail}",
        example "<root term>:\n  default:\n    members: [first]\n    affinity: { mode: header, header_name: \"\" }",
        detail "<set noun> 'default' affinity.header_name must not be empty (an empty HTTP header field-name silently disables session affinity)";

    CONFIG_MEMBER_SET_FALLBACK_CYCLE = 3109, Config, Fatal, "config-member-set-fallback-cycle", "1.6.0", false,
        "Member sets' on_exhausted fallbacks form a cycle",
        "Following the `on_exhausted` fallback from member set to member set leads back to a set already visited. The runtime loop guard would cut the ring on re-entry, so every set in it 503s instead of degrading.",
        "Break the cycle the message prints: point one member set at a set outside the ring, or remove its `on_exhausted`."
        => config_member_set_fallback_cycle(detail) "{detail}",
        example "<root term>:\n  a: { members: [m1], on_exhausted: { fallback_<set noun>: b } }\n  b: { members: [m2], on_exhausted: { fallback_<set noun>: a } }",
        detail "fallback_<set noun> cycle detected: a -> b -> a; on_exhausted fallback chains must not loop — the runtime loop guard terminates a cycle on re-entry, so every <set noun> in the ring 503s instead of degrading. Break the cycle (point one <set noun> at a non-looping <set noun> or remove its on_exhausted)";

    CONFIG_MEMBER_SET_BREAKER_INVALID = 3110, Config, Fatal, "config-member-set-breaker-invalid", "1.6.0", false,
        "A member set's circuit-breaker settings are invalid",
        "A `breaker:` value is out of range: a cooldown of 0 (which re-admits a tripped backend at once), `max_cooldown_secs` below `base_cooldown_secs`, a trip `min_requests`, `window_secs` or `consecutive_n` of 0, or an error-rate `threshold` outside (0.0, 1.0]. A plugin instance's `plugins.breakers.<instance>` block is judged by the same rules, merged over its kind's default, with `max_cooldown_secs` at most 3600; the block is also refused when it names no configured plugin instance, or a name configured under two kinds.",
        "Fix the field the message names under `<root term>.<set>.breaker:` or `plugins.breakers.<instance>:` (or name a configured instance); docs/circuit-breaker.md gives every default."
        => config_member_set_breaker_invalid(detail) "{detail}",
        example "<root term>:\n  default:\n    members: [first]\n    breaker: { base_cooldown_secs: 0 }",
        detail "<set noun> 'default' breaker base_cooldown_secs must be >= 1 (got 0); a zero cooldown re-admits a tripped backend immediately, defeating the breaker's back-off";

    CONFIG_MEMBER_SET_HOOKS_INVALID = 3111, Config, Fatal, "config-member-set-hooks-invalid", "1.6.0", false,
        "A member set's hook list is invalid",
        "A member set's `hooks:` list names a hook that is not defined under top-level `hooks:`, names a tap (only a gate can influence routing), or names a built-in ordering strategy this binary was built without.",
        "Define the hook under top-level `hooks:`, use a gate, or name a strategy this build carries (`busbar --help` lists the build's features)."
        => config_member_set_hooks_invalid(detail) "{detail}",
        example "<root term>:\n  default:\n    members: [first]\n    hooks: [pii-scrub]   # not defined under hooks:",
        detail "<set noun> 'default' references unknown hook 'pii-scrub'; define it under top-level `hooks:`";

    CONFIG_HOOK_INVALID = 3112, Config, Fatal, "config-hook-invalid", "1.6.0", false,
        "A hook definition is invalid",
        "An entry under top-level `hooks:` (or `global_hooks:`) cannot work as written: it names no plugin, a tap asks to rewrite or to be the default ordering, it takes a reserved name, more than one hook is the default, its timeout is out of range, or its `on_error` chain names an unknown fallback, a tap, an absent ordering strategy or loops.",
        "Fix the hook the message names: set `module:` to a `kind: hook` plugin, use `kind: gate` where it must decide, rename it off reserved words, and end every `on_error` chain on nothing, weighted, reject, first or an ordering strategy."
        => config_hook_invalid(detail) "{detail}",
        example "hooks:\n  audit-tap:\n    module: audit\n    kind: tap\n    prompt: rw",
        detail "hook 'audit-tap' is a tap with `prompt: rw`, but only a gate can rewrite (a tap never replies). Use `kind: gate`, or lower to `prompt: ro`";

    CONFIG_AUTH_POLICY_INVALID = 3113, Config, Fatal, "config-auth-policy-invalid", "1.6.0", false,
        "An auth policy or key lifetime setting is invalid",
        "A setting under `auth:` that governs minted keys cannot hold: a duration that does not parse, a per-role mint ceiling wider than the deployment-wide policy, a delegated admin scope that does not parse, or a browser-login method without a `public_url:` to build its redirect URLs.",
        "Fix the named setting: durations are written like `30d` or `12h`, per-role ceilings must stay within `auth.policy`, and a browser login needs top-level `public_url: https://<busbar-host>`."
        => config_auth_policy_invalid(detail) "{detail}",
        example "auth:\n  policy:\n    binding_modes: [time-bound]\n    mint_ceilings:\n      ci: { binding_modes: [both] }",
        detail "auth.policy.mint_ceilings.ci.binding_modes names 'both', which auth.policy.binding_modes does not allow; a per-role ceiling cannot widen the deployment-wide binding modes";

    CONFIG_ROLE_BINDING_INVALID = 3114, Config, Fatal, "config-role-binding-invalid", "1.6.0", false,
        "A role binding is invalid",
        "An entry under `auth.role_bindings` names a module that is in neither auth chain, a role that shadows the reserved operator principal, an unknown admin scope or admin verb, a grant kind no installed plane declares, or a group that does not exist. A binding like that grants nothing, or grants something other than what it says.",
        "Fix the binding the message names; the message prints the exact YAML to add where a module or group is missing."
        => config_role_binding_invalid(detail) "{detail}",
        example "auth:\n  role_bindings:\n    <auth instance>:\n      engineers: { group: eng }   # no group `eng`",
        detail "role_bindings.<auth instance>.engineers names group 'eng', which does not exist.\nPaste this under groups and set its limits:\n\n  eng:\n    limits:\n      - { requests: 0, per: minute }\n";

    CONFIG_AUTH_CHAIN_INVALID = 3115, Config, Fatal, "config-auth-chain-invalid", "1.6.0", false,
        "The auth chain cannot authenticate as configured",
        "The data-plane or admin auth chain is incomplete: it names a module that was removed, it verifies busbar-signed keys without an `auth.signing_key` or without any way to mint one, an operator token sits on a module that is not the operator provider, or the operator token has no answer. Busbar refuses rather than start with an auth surface that admits the wrong callers or none.",
        "Follow the message: generate a signing key with `busbar --generate-signing-key` and reference it from `auth.signing_key`, name `keys` or an IdP plugin in `auth.chain`, and keep the operator token on the operator provider."
        => config_auth_chain_invalid(detail) "{detail}",
        example "auth:\n  chain: [keys]          # no signing_key",
        detail "auth.signing_key is required for signed-token auth (auth.chain names the built-in `keys` verifier), but none is set - and busbar no longer auto-generates one. Generate a key with `busbar --generate-signing-key`, then set auth.signing_key to a secret reference for it (a shorthand an admitted secret module declares, or `{ module: …, settings: … }`; a SHARED secret across nodes for a fleet)";

    /// RETIRED before 1.6.0 shipped: auth is plane-agnostic. Nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    CONFIG_PLANE_OPEN_TO_ANONYMOUS = 3116, Config, Fatal, "config-plane-open-to-anonymous", "1.6.0", true,
        "A plane is configured while the data-plane auth chain is empty — RETIRED",
        "RETIRED. Nothing emits this code: auth is plane-agnostic, and no plane has a refusal of its own. An empty `auth.chain` is refused for every plane alike (\"auth.chain is empty: no verifier, so nobody could be admitted\"); an open deployment names `auth: { chain: [anonymous] }` and is narrowed by `role_bindings.anonymous` on every plane.",
        "Nothing emits this code. To serve callers that present no credential, write `auth: { chain: [anonymous] }` and grant them under `role_bindings.anonymous`; see the auth chapter of docs/configuration.md.";

    CONFIG_SETTING_OUT_OF_RANGE = 3117, Config, Fatal, "config-setting-out-of-range", "1.6.0", false,
        "A global limit or timing setting is out of range",
        "A value under `limits:`, `health:`, `routing:` or `advanced:` is outside what busbar can run with: a timeout or interval of 0 (which fails or disables the thing it bounds), a size below its floor or above its ceiling, a duration above the 30-year ceiling the runtime's clock arithmetic can hold, or reasoning-effort budgets that are zero or not ascending. One case is converted, not refused: `advanced.usage_flush_interval_ms: 0` is raised to 1 ms and logged as a warning carrying this code.",
        "Set the named key within the range the message states, or omit it to take the default; docs/configuration.md lists every default."
        => config_setting_out_of_range(detail) "{detail}",
        example "limits:\n  upstream_request_timeout_secs: 0",
        detail "limits.upstream_request_timeout_secs must be >= 1 (0 would time out every upstream call instantly)";

    CONFIG_RATE_CARD_INVALID = 3118, Config, Fatal, "config-rate-card-invalid", "1.6.0", false,
        "A rate card or fee is invalid",
        "A rate card or fee cannot be priced as written: a rate that is negative, not finite or implausibly large, a unit or class the plane does not declare or count, a reserved class priced by name, a rate card entry for a lane that is not defined, a configured lane that a present rate card has no entry for, or a negative per-request fee.",
        "Fix the named entry: price only the units and classes the plane declares, give every configured lane an entry when a rate card is present (a declared class an entry leaves out is recorded and billed nothing; 0 states it free on purpose), keep rates finite and non-negative, and name only defined lanes."
        => config_rate_card_invalid(detail) "{detail}",
        example "rate_card:\n  undefined-lane: { units: { <unit>: \"1.25\" } }   # no such member",
        detail "rate_card names <member noun> 'undefined-lane', which is not defined under <members key>:";

    CONFIG_GROUP_INVALID = 3119, Config, Fatal, "config-group-invalid", "1.6.0", false,
        "A group's limits are invalid",
        "A group under `groups:` sets a limit of 0, which rejects every request through the group instead of bounding it.",
        "Use a positive limit, or remove the limit to leave that dimension unbounded."
        => config_group_invalid(detail) "{detail}",
        example "groups:\n  eng:\n    limits:\n      - { requests: 0, per: minute }",
        detail "groups.eng has a `requests` limit of 0, which rejects every request through the group from the first admission; set a positive amount, or set `enabled: false` to freeze the group explicitly";

    CONFIG_STORE_INVALID = 3120, Config, Fatal, "config-store-invalid", "1.6.0", false,
        "A feature needs a store the config does not name, or the store block names no module",
        "Busbar keeps keys minted by the admin API, group budgets and spend, priced usage, the core token issuer's records and the admin configuration overlay in the store named by top-level `store:`. Config is literal: a config with no `store:` block has no store and boots without one, but each feature that keeps such records is refused by name when no store is named, and a `store:` block that is written must name its `module:`.",
        "Add `store: { module: <store plugin> }` (naming a store module and its `settings:`; see that plugin's own documentation), or remove the feature the refusal names. For what 1.5.5 did with no block (state kept in RAM, lost on restart), name the compiled-in `memory` store: the one-time upgrade of a 1.5.5 config.yaml with no block writes exactly that."
        => config_store_invalid(detail) "{detail}",
        example "store:\n  module: \"\"",
        detail "store.module must be non-empty; name the configured Store plugin";

    CONFIG_SECRET_REFERENCE_INVALID = 3121, Config, Fatal, "config-secret-reference-invalid", "1.6.0", false,
        "A secret reference or secret module setting is invalid",
        "A secret is referenced in a way busbar cannot resolve safely: `none` where a credential is required, a reference form the setting does not accept, a shorthand no admitted secret module declares, or module-level settings on a secret module linked into this build that takes none.",
        "Write the canonical `{ module: <secret module>, settings: {...} }` reference, or a shorthand an admitted secret module declares (`busbar --list-plugins` shows them)."
        => config_secret_reference_invalid(detail) "{detail}",
        example "auth:\n  signing_key: { <shorthand>: signing }   # no admitted secret module declares `<shorthand>`",
        detail "auth.signing_key: `{<shorthand>: …}` is a secret shorthand, and no admitted secret module declares `<shorthand>`. Install a signed `kind: secret` module that declares `<shorthand>` into plugins.dir and admit it (plugins.enabled, plugins.trust), or write the canonical `{ module: <secret module>, settings: { … } }` reference. `busbar --list-plugins` shows what was admitted";

    CONFIG_METADATA_HOST_ENTRY_INVALID = 3122, Config, Fatal, "config-metadata-host-entry-invalid", "1.6.0", false,
        "A metadata host list entry can never match",
        "`security.blocked_metadata_hosts` is matched by exact IP or hostname. An entry with a CIDR (`/`) or one that maps to no host would silently never match, leaving the protection it was meant to add a no-op.",
        "List exact IPs or hostnames, for example `169.254.169.254`, not `169.254.0.0/16`."
        => config_metadata_host_entry_invalid(detail) "{detail}",
        example "security:\n  blocked_metadata_hosts: [169.254.0.0/16]",
        detail "security.blocked_metadata_hosts entry '169.254.0.0/16' contains '/' (CIDR is not supported here): these lists are matched by EXACT IP or hostname, so a CIDR/slash entry silently never matches and is a no-op. List exact IPs/hostnames instead (e.g. '169.254.169.254', not '169.254.0.0/16')";

    CONFIG_PROVIDER_INVALID = 3123, Config, Fatal, "config-provider-invalid", "1.6.0", false,
        "A provider definition is invalid",
        "A provider's settings cannot work: a health interval or timeout of 0 or above its ceiling, an `error_map` class that does not exist, a `path` or `path_base` that does not begin with `/`, or an option the provider's protocol does not take.",
        "Fix the field the message names under `providers.<name>:`; docs/providers.md documents every provider field."
        => config_provider_invalid(detail) "{detail}",
        example "providers:\n  example-provider:\n    base_url: https://api.example.com\n    path: v1/resource",
        detail "provider 'example-provider' path 'v1/resource' must begin with '/': a path override is appended to base_url verbatim, so a path that does not start with '/' fuses into the host (e.g. base_url + 'v1/resource') and can redirect signed traffic to an attacker-controlled host";

    CONFIG_PROVIDER_DESTINATION_BLOCKED = 3124, Config, Fatal, "config-provider-destination-blocked", "1.6.0", false,
        "A provider URL targets a blocked cloud-metadata host",
        "A provider's `base_url`, `base_url` + `path`, `base_url` + `path_base` or `token_url` resolves to a cloud-metadata (IMDS) endpoint on `security.blocked_metadata_hosts`. Busbar would send credentials there, so it refuses the configuration.",
        "Point the provider at its real API host. No setting admits a cloud-metadata host (BUSBAR-3136), so do not try to allow-list it; if the credential is for a cloud API, use that platform's workload identity."
        => config_provider_destination_blocked(detail) "{detail}",
        example "providers:\n  internal:\n    base_url: http://169.254.169.254",
        detail "provider 'internal' base_url 'http://169.254.169.254' targets a blocked cloud-metadata host '169.254.169.254' (cloud-metadata/IMDS endpoints are denied; ...)";

    CONFIG_PROVIDER_CREDENTIAL_INVALID = 3125, Config, Fatal, "config-provider-credential-invalid", "1.6.0", false,
        "A provider's credential cannot be used as configured",
        "A provider's outbound credential is invalid for its auth style: the referenced secret does not parse (a service-account key, a signing key), required auth settings are missing, or the settings contradict the style. The message names the provider, the style and the secret's source, never its value.",
        "Fix the secret the message points at (its secret module source) or the provider's auth settings, then run `busbar --validate`."
        => config_provider_credential_invalid(detail) "{detail}",
        example "providers:\n  example-provider:\n    auth: jwt-bearer\n    api_key: { module: <secret module>, settings: { … } }   # not a service-account JSON",
        detail "provider 'example-provider' jwt-bearer credential (from secret module '<secret module>') is invalid: service-account key is not JSON";

    CONFIG_PROVIDER_PROTOCOL_UNKNOWN = 3126, Config, Fatal, "config-provider-protocol-unknown", "1.6.0", false,
        "A provider names a protocol this build does not speak",
        "A provider's `protocol:` is not one this binary carries: it is misspelled, or the build has no plane that speaks it.",
        "Use one of the protocols the message lists, or run a build that carries the plane for it."
        => config_provider_protocol_unknown(detail) "{detail}",
        example "providers:\n  example-provider:\n    protocol: alpah",
        detail "provider 'example-provider' has unknown protocol 'alpah': must be one of: alpha, beta";

    CONFIG_PLANE_MEMBER_SET_INVALID = 3127, Config, Fatal, "config-plane-member-set-invalid", "1.6.0", false,
        "A plane section's member set is invalid",
        "A member set in a plane section (at a set path the plane declares) is not one its walk can be built from: under a set key the plane declared, the key holds no map of named sets, a set is no map, writes no `members:` list, has a `member_granted` that is neither true nor false, or a `breaker:` block with a field the breaker does not have; a member's `tier` is neither a word nor an unsigned integer that fits u32; one set name is held by two of the plane's set paths; a set writes a key core does not read and the plane's schema does not state; a set writes `hooks:`, which no section set honours; or a set shares its name with a registration of the section, or a member is another plane's registration or no registration of the section.",
        "Fix the member set the message names: write it under the set path the plane declares as `<name>: { members: [..] }`, name only members registered in the same plane section, give the set its own name, and attach ordering and gating hooks through the section's `hooks:`."
        => config_plane_member_set_invalid(detail) "{detail}",
        example "<root term>:\n  <set key>:\n    search: { members: [missing] }",
        detail "<root term>: member group `search`: member `missing` names no registration of the `<root term>:` section";

    CONFIG_PROVIDER_REFERENCE_UNKNOWN = 3128, Config, Fatal, "config-provider-reference-unknown", "1.6.0", false,
        "A reference names a provider that is not defined or speaks the wrong protocol",
        "config.yaml (or a plane section) names a provider that providers.yaml and `providers:` do not define, or one whose protocol the referencing plane does not speak.",
        "Define the provider, fix the spelling, or point the reference at a provider of the right protocol; the message lists the valid choices."
        => config_provider_reference_unknown(detail) "{detail}",
        example "<root term>:\n  <members key>:\n    fast: { provider: example-eu }   # not in providers.yaml",
        detail "provider 'example-eu' referenced in config.yaml not found in providers.yaml";

    CONFIG_SECTION_INVALID = 3129, Config, Fatal, "config-section-invalid", "1.6.0", false,
        "A configuration section is not valid for this build",
        "A top-level section does not parse into its shape, its registry fails its own checks, or it configures a plane whose implementation this binary does not link. The message names the section and the reason.",
        "Fix the section as the message describes, or remove a section this build does not carry."
        => config_section_invalid(detail) "{detail}",
        example "<section>:\n  issuer: https://busbar.example.com",
        detail "<section>: configured, but the plane that owns it is not linked into this binary";

    CONFIG_ADMIN_LISTENER_EXPOSED = 3130, Config, Fatal, "config-admin-listener-exposed", "1.6.0", false,
        "The admin listener is network-exposed without mTLS",
        "`admin_listen` binds a non-loopback address but `admin_tls.client_ca` is unset, so the admin plane would accept connections from the network without client certificates.",
        "Set `admin_tls.client_ca` to require client certificates, or bind `admin_listen` to a loopback address."
        => config_admin_listener_exposed(detail) "{detail}",
        example "admin_listen: 0.0.0.0:9090",
        detail "admin_listen '0.0.0.0:9090' is network-exposed but the admin plane has no mTLS (admin_tls.client_ca is unset). Require client certificates by supplying admin_tls.client_ca, bind admin_listen to loopback, or set admin_require_mtls: false to deliberately run a token-only admin plane (e.g. behind a mesh)";

    CONFIG_EXPORT_INVALID = 3131, Config, Fatal, "config-export-invalid", "1.6.0", false,
        "An export sink definition is invalid",
        "An entry under `export:` cannot deliver what it promises: an unknown module, settings the module refuses, a stream or field that does not exist, has no producer or that the module cannot carry, a duplicate, an empty list, a pinned field left out, or `durable: true` that this release does not implement.",
        "Fix the sink the message names; the message lists the valid streams and fields. The `export` section of docs/configuration.md describes the sinks, and docs/export/busbar.content.v2.schema.json is the content schema."
        => config_export_invalid(detail) "{detail}",
        example "export:\n  siem:\n    module: <export module>\n    streams: [audit]",
        detail "export.siem.streams: `audit` is NOT a stream — it was a use case, not a data type";

    CONFIG_DESTINATION_REFUSED = 3132, Config, Fatal, "config-destination-refused", "1.6.0", false,
        "An outbound destination is refused by the egress policy",
        "A configured outbound URL (an upstream, a token endpoint, a sink) is not one busbar will send to: it is malformed, uses plaintext for a public host, or targets a blocked cloud-metadata host.",
        "Use an `https://` URL for a public host, fix the URL the message names, or point the URL at its real host: no setting admits a cloud-metadata host (BUSBAR-3136)."
        => config_destination_refused(detail) "{detail}",
        example "providers:\n  remote: { base_url: http://api.example.com }",
        detail "provider 'remote' base_url claim 'http' must use a secure connection for a public host; plaintext is permitted only for a private/loopback local upstream";

    /// The admin API error envelope's `diag` for `error.code = not_found`.
    ADMIN_NOT_FOUND = 8101, Governance, Actionable, "admin-not-found", "1.6.0", false,
        "The admin resource named in the request does not exist",
        "The path names a resource (a key, a group, a hook, an exporter, a plugin) that this deployment does not have, or one that cannot exist in its current mode (a key read with governance disabled). The response's `message` names the missing thing.",
        "List the collection (for example `GET /api/v1/admin/keys`) to find the right name or id, or create the resource first.";

    /// The admin API error envelope's `diag` for `error.code = unauthorized`.
    ADMIN_UNAUTHORIZED = 8102, Governance, Actionable, "admin-unauthorized", "1.6.0", false,
        "The admin request carries no valid admin credential",
        "The request reached `/api/v1/admin` without a credential the `admin_auth:` chain accepts: no `Authorization: Bearer` header, an unknown or expired token, or a key that is not an admin credential (`invalid_api_key`).",
        "Send the operator admin credential (or a credential your admin auth plugin accepts) in `Authorization: Bearer <token>`. docs/admin-api.md covers the auth chain.";

    /// The admin API error envelope's `diag` for `error.code = method_not_allowed`.
    ADMIN_METHOD_NOT_ALLOWED = 8103, Governance, Actionable, "admin-method-not-allowed", "1.6.0", false,
        "The admin path does not take this HTTP method",
        "The path exists on the admin surface, but not with the method the request used (for example a `DELETE` on a read-only collection).",
        "Use a method the path documents; the OpenAPI document at /docs/api/ lists every path and method.";

    /// The admin API error envelope's `diag` for `error.code = forbidden`.
    ADMIN_FORBIDDEN = 8104, Governance, Actionable, "admin-forbidden", "1.6.0", false,
        "The admin credential's scope does not cover this call",
        "The caller authenticated, but its admin scope (read-only, or a role binding's verb list) does not include this operation. The message names the scope that would have sufficed.",
        "Call with a credential whose scope covers the operation, or widen the role binding's `admin_scope` or `verbs`.";

    /// The admin API error envelope's `diag` for `error.code = invalid_request`.
    ADMIN_INVALID_REQUEST = 8105, Governance, Actionable, "admin-invalid-request", "1.6.0", false,
        "The admin request is malformed or fails validation",
        "The request body or its parameters are not what the operation takes: a malformed JSON body, an unknown or missing field, a value out of range, or a configuration change that fails the same validation `busbar --validate` runs. The message says which.",
        "Fix the request as the message describes; the OpenAPI document at /docs/api/ gives each operation's schema.";

    /// The admin API error envelope's `diag` for `error.code = version_conflict`.
    ADMIN_VERSION_CONFLICT = 8106, Governance, Actionable, "admin-version-conflict", "1.6.0", false,
        "The If-Match version is stale",
        "The request's `If-Match` names a version of the resource that is no longer current: someone else changed it after you read it. This is retryable.",
        "Re-read the resource, re-apply your change to the current version, and retry with the new `ETag`.";

    /// The admin API error envelope's `diag` for `error.code = conflict`.
    ADMIN_CONFLICT = 8107, Governance, Actionable, "admin-conflict", "1.6.0", false,
        "The admin request contradicts the server's state",
        "The request cannot apply to the current state and a retry will not change that: governance is disabled, a base-defined hook cannot be removed, a grant is immutable, a duplicate already exists, or an idempotency key is still in flight. The message says which.",
        "Change the request (or the state it depends on) as the message describes; this is not a transient error.";

    /// The admin API error envelope's `diag` for `error.code = rate_limited`.
    ADMIN_RATE_LIMITED = 8108, Governance, Actionable, "admin-rate-limited", "1.6.0", false,
        "The admin mutation rate limit is exhausted",
        "The caller has used its per-minute budget of admin mutations. Reads are not limited.",
        "Wait for the window the `retry-after` header gives (at most a minute) and retry; batch changes where the API allows.";

    /// The admin API error envelope's `diag` for `error.code = internal`.
    ADMIN_INTERNAL = 8109, Governance, Actionable, "admin-internal", "1.6.0", false,
        "The admin call failed inside busbar",
        "An internal failure (a store or plugin error) stopped the call. The response never carries the cause, which may be sensitive; the server log carries it under its own code.",
        "Check the busbar log at the time of the call for the error line and its code, then retry once the cause is fixed.";

    /// The admin API error envelope's `diag` for `error.code = unavailable`.
    ADMIN_UNAVAILABLE = 8110, Governance, Actionable, "admin-unavailable", "1.6.0", false,
        "The admin call could not complete within its bound",
        "An operation that is normally fast could not start or finish in time (for example the plugin catalog scan), or no administrative surface is mounted on this listener. The call was abandoned rather than left to hang.",
        "Retry after a short wait. If it persists, check the server log and the store's health.";

    /// The admin API error envelope's `diag` for `error.code = unpriced_class`.
    ADMIN_UNPRICED_CLASS = 8111, Governance, Actionable, "admin-unpriced-class", "1.6.0", false,
        "A usage read names a class the rate card does not price",
        "A usage query asked for a class the rate card in force does not price, so there is no amount to report for it.",
        "Price the class on the plane's rate card, or drop it from the query.";

    /// The admin API error envelope's `diag` for `error.code = request_too_large`.
    ADMIN_REQUEST_TOO_LARGE = 8112, Governance, Actionable, "admin-request-too-large", "1.6.0", false,
        "The admin request body exceeds the configured limit",
        "The request body is larger than the admin surface accepts.",
        "Send a smaller body (split a bulk change into several requests), or raise the configured admin body limit.";

    /// The admin API error envelope's `diag` for `error.code = (any other)`.
    ADMIN_REQUEST_REFUSED = 8199, Governance, Actionable, "admin-request-refused", "1.6.0", false,
        "The admin request was refused",
        "The admin surface refused the request for a reason the `error.code` field names. This code covers refusals without a more specific admin code.",
        "Read `error.code` and `error.message` in the response; docs/admin-api.md lists every error code.";

    /// One source spent its budget of refused admin credentials; it is answered 429 until the window passes.
    ADMIN_AUTH_THROTTLED_SOURCE = 4038, Auth, BenignRecurring, "admin-auth-throttled-source", "1.6.0", false,
        "Admin door: a source's refused-credential budget is spent",
        "A source presented `auth.login_limits.admin.max_failures` admin credentials that were refused inside the window. Further admin requests from it get 429 `rate_limited` (BUSBAR-8108) with the real Retry-After, before any credential is judged. Requests that present no credential are never counted. Logged at warn and audited (`admin.auth_throttled`) once per source and window.",
        "Check who is guessing the admin credential from that source. Use a long random operator token: at least 32 random bytes (for example `openssl rand -hex 32`).";

    /// RETIRED in 1.6.0: nothing emits it. Core holds only the operator token's SHA-256, so it cannot see the token's length.
    ADMIN_OPERATOR_TOKEN_SHORT = 4042, Auth, Actionable, "admin-operator-token-short", "1.6.0", true,
        "Operator token is shorter than 32 bytes — RETIRED",
        "RETIRED. Nothing emits this code: in 1.6 config.yaml holds the operator token's SHA-256 (`settings: {sha256: ...}`), never the token, so busbar cannot see the token's length at boot or reload. Its entropy is still the only thing between an online guesser and the admin API.",
        "Nothing emits this code. Use at least 32 random bytes for the operator token (for example `openssl rand -hex 32`) and configure its SHA-256.";

    /// A key-bound token or a proof-of-possession presentation was refused. Emitted per refusal by `auth::sender`, never with the token.
    AUTH_SENDER_CONSTRAINT_REFUSED = 4032, Auth, Actionable, "auth-sender-constraint-refused", "1.6.0", false,
        "Sender-constrained credential refused",
        "A key-bound token or a proof-of-possession presentation was refused because its sender constraint was not met or cannot be verified here",
        "Have the client present its key-bound token with the proof of possession the refusal names (an issuer that verifies such proofs must be configured) or an unbound token; if the IdP binds tokens for bearer-only clients, change the IdP client";

    /// A login-limits setting is out of range or malformed; boot refuses.
    CONFIG_LOGIN_LIMITS_INVALID = 3133, Config, Fatal, "config-login-limits-invalid", "1.6.0", false,
        "A login attempt limit setting is invalid",
        "A key of `auth.login_limits`, a provider's `browser_login.max_failures` or `browser_login.failure_window`, `client_address.trusted_proxies` or `client_address.header` is out of range or does not parse, so busbar refuses the config rather than run with a limit nobody chose. Counts are 1..=100 (per account) or at least 1, windows 1m..=24h, `per_account.max_failures` may not exceed `per_source.max_failures`, every trusted proxy is an IP or a CIDR, and the forwarded header is `x-forwarded-for` or `forwarded`.",
        "Fix the key the message names.";

    /// A first-start owner made no progress write for longer than its step budget.
    FIRST_START_SLOW_STEP = 9016, Boot, Actionable, "first-start-slow-step", "1.6.0", false,
        "First start step slower than its budget (waiters may take over)",
        "A first-start owner went longer than the step budget (45 s, plus 35 s for a step that runs inside a plane's READY) between two progress writes. Waiting replicas take over after 90 s without progress, so a gap near that window risks retiring a live owner. The line names the step and the gap.",
        "Find what made the step slow (plugin load or open, driver build, the store, an import page) and make it faster. A single replica is not at risk; several replicas sharing the store are.";

    /// This process retired a first-start owner whose progress rows did not change for the stall window and took over its first start.
    FIRST_START_TAKEOVER = 9014, Boot, Actionable, "first-start-takeover", "1.6.0", false,
        "Took over a stalled first start (the previous owner is retired)",
        "An unpublished first start of this dataset was owned by another writer whose progress rows stayed byte-for-byte unchanged for the whole stall window (90 s plus 35 s per plane already done), so this process retired that writer and now owns the first start. Logged only when the takeover Register applied. The line names the dataset, the previous and new writer ids, the stall, the window and the observed digest. The previous owner, if still alive, is fenced and fails boot asking for reconciliation.",
        "Find out why the previous owner stopped: it crashed, was killed, or hung past its own deadlines (a plugin READY, an unavailable store). No action is needed for the dataset; this process finishes first start.";

    /// A first-start takeover was attempted but its outcome is unknown or it was refused; boot refuses.
    FIRST_START_TAKEOVER_UNCONFIRMED = 9015, Boot, Actionable, "first-start-takeover-unconfirmed", "1.6.0", false,
        "First-start takeover not confirmed (outcome unknown or refused)",
        "This process tried to take over a stalled first start, but the store did not confirm it: either the outcome is unknown (the previous writer may or may not have been retired) or the store refused it with no effect. Nothing claims the takeover happened; boot then refuses with the store admission error that follows this line.",
        "Check the store's health and restart. The next start reads the dataset as it is: it waits on the owner, or takes over at once if the earlier takeover did apply.";

    /// One account has been throttled in more than four consecutive failure windows: a targeted account.
    LOGIN_ACCOUNT_THROTTLE_SUSTAINED = 4041, Auth, Actionable, "login-account-throttle-sustained", "1.6.0", false,
        "An account has been throttled for more than four consecutive windows",
        "Someone keeps spending one account's failure budget, window after window. busbar keeps refusing (inside busbar only; the directory is protected), but the real user cannot sign in either. The log carries the account's key fingerprint, never the name. Warned once per window while it lasts.",
        "Treat it as a security event: find the sources in the audit log and block them upstream. Tell the user; consider a trusted network path for them.";

    /// A credential sign-in or admin request came from a source busbar cannot identify; a sign-in is judged in the one shared per-source bucket, an admin request is not bucketed.
    LOGIN_CLIENT_ADDRESS_UNKNOWN = 4036, Auth, Actionable, "login-client-address-unknown", "1.6.0", false,
        "Client address unknown: one shared per-source login budget",
        "busbar could not tell who sent a request: the server has no socket peer (an embedded server), a trusted proxy forwarded an unparseable hop, or a private or loopback peer sent `X-Forwarded-For` or `Forwarded` while `client_address.trusted_proxies` is empty, which means an ingress sits in front of busbar and every user would otherwise share one bucket. Every such sign-in request is judged in one shared per-source bucket (sign-in begins, callbacks and credential form submissions of every unknown client together), so behind an ingress all users share one budget; the per-account limiter still applies. An admin request from an unknown source is never counted or throttled by the admin door's per-source budget of refused admin credentials (`auth.login_limits.admin`), which judges known sources only. Warned once, then at debug.",
        "List the ingress or load balancer addresses in `client_address.trusted_proxies` (and set `client_address.header` if it sends `Forwarded`).";

    /// Credential sign-in failures on this node passed the global alarm threshold; per-source limits are tightened.
    LOGIN_GLOBAL_ALARM = 4034, Auth, Actionable, "login-global-alarm", "1.6.0", false,
        "Credential sign-in failures passed the global alarm threshold",
        "More than `auth.login_limits.global.max_failures_per_minute` credential sign-in failures happened on this node in one minute: the shape of a distributed password spray. busbar does not refuse everyone; while the alarm holds it cuts each source's failure ceiling to a quarter and its submission rate to a third, and records `auth.login_alarm`. Warned once per trip; the clear is logged at info.",
        "Investigate the spray (sources, targeted accounts in the audit log). Put a WAF rate limit in front of `POST /auth/token` if it persists.";

    /// `POST /auth/delegate` refused: `auth.policy.delegated_mint` is not enabled (403).
    DELEGATE_MINT_DISABLED = 4046, Auth, BenignRecurring, "delegate-mint-disabled", "1.6.0", false,
        "Delegated mint refused: delegated_mint is disabled",
        "A verified caller asked `POST /auth/delegate` for a delegated token, but `auth.policy.delegated_mint.enabled` is false, so nothing may delegate. Live delegated tokens stay valid until their expiry.",
        "Enable `auth.policy.delegated_mint` if this deployment delegates credentials.";

    /// `POST /auth/delegate` refused: the root key is not one of `delegated_mint.principals` (403).
    DELEGATE_PRINCIPAL_NOT_ALLOWED = 4047, Auth, BenignRecurring, "delegate-principal-not-allowed", "1.6.0", false,
        "Delegated mint refused: the key is not an allowed principal",
        "The caller's root key is not listed by id, group or labels in `auth.policy.delegated_mint.principals`.",
        "Add the key, its group or its labels to `delegated_mint.principals`, or mint with an allowed key.";

    /// `POST /auth/delegate` refused: the caller class may not delegate (403).
    DELEGATE_CALLER_REFUSED = 4048, Auth, BenignRecurring, "delegate-caller-refused", "1.6.0", false,
        "Delegated mint refused: this kind of caller cannot delegate",
        "Only a verified stored key (`bbk_`) or a delegated token (`bbd_`) may delegate. A synthesized principal, a ticket, a nested or hook child unit, an admin key and a credential verified under another governance are refused.",
        "Mint with a stored data-plane key.";

    /// `POST /auth/delegate` refused: the credential was presented sender-constrained (proof-of-possession) (403).
    DELEGATE_SENDER_CONSTRAINED = 4049, Auth, BenignRecurring, "delegate-sender-constrained", "1.6.0", false,
        "Delegated mint refused: a sender-constrained presentation",
        "A sender-constrained (proof-of-possession) presentation never yields a plain bearer delegate, the same rule `/auth/token` applies.",
        "Present the key as a plain bearer credential.";

    /// `POST /auth/delegate` refused: the key's linked subject is held (403).
    DELEGATE_SUBJECT_HELD = 4050, Auth, BenignRecurring, "delegate-subject-held", "1.6.0", false,
        "Delegated mint refused: the key's subject is held",
        "The root key's linked identity is held (a self-serve hold or an offboarding hold of its identity provider), so it may not delegate.",
        "Release the hold if the subject is active.";

    /// `POST /auth/delegate` refused: a scope asked for is invalid or not held by the caller (403).
    DELEGATE_SCOPE_REFUSED = 4051, Auth, BenignRecurring, "delegate-scope-refused", "1.6.0", false,
        "Delegated mint refused: a scope is invalid or not held",
        "Every kind must be a plane-declared grant kind with an explicit, non-empty list, never `*`, and each scope must be one the caller holds.",
        "Ask for a subset of the caller's own scopes.";

    /// `POST /auth/delegate` refused: the audience asked for is not the caller's own (403).
    DELEGATE_AUDIENCE_REFUSED = 4052, Auth, BenignRecurring, "delegate-audience-refused", "1.6.0", false,
        "Delegated mint refused: the audience differs from the caller's",
        "A delegate keeps its caller's audience. A stated `audience` other than the caller's own is refused.",
        "Omit `audience`, or state the caller's own.";

    /// `POST /auth/delegate` refused: the TTL is zero, above the cap, or the caller is expiring (403).
    DELEGATE_TTL_REFUSED = 4053, Auth, BenignRecurring, "delegate-ttl-refused", "1.6.0", false,
        "Delegated mint refused: the TTL is not allowed",
        "`ttl_secs` must be above zero and at most min(`delegated_mint.max_ttl`, `auth.policy.max_ttl`); the expiry is also clamped to the caller's own, and a caller with no time left is refused.",
        "Ask for a shorter TTL.";

    /// `POST /auth/delegate` refused: the delegation chain would exceed `max_depth` (403).
    DELEGATE_DEPTH_EXCEEDED = 4054, Auth, BenignRecurring, "delegate-depth-exceeded", "1.6.0", false,
        "Delegated mint refused: delegation depth exceeded",
        "A delegate of a delegate counts one level per ancestor; the chain may not exceed `delegated_mint.max_depth` (at most 3).",
        "Mint from a shallower credential, or raise `max_depth`.";

    /// `POST /auth/delegate` refused: a spend ceiling cannot be honoured (403).
    DELEGATE_CEILING_REFUSED = 4055, Auth, BenignRecurring, "delegate-ceiling-refused", "1.6.0", false,
        "Delegated mint refused: spend ceiling refused",
        "The spend ceiling asked for (or required by `require_ceiling`) is not allowed: zero, above `max_ceiling_micros`, or not enforced by this build.",
        "Omit or lower `spend_ceiling_micros`.";

    /// `/auth/delegate` refused: the root key's per-node delegate rate is spent, or the node's rate table is full (429).
    DELEGATE_RATE_LIMITED = 4056, Auth, BenignRecurring, "delegate-rate-limited", "1.6.0", false,
        "Delegated mint or revoke refused: rate limited",
        "Mints and revokes are counted per root key, per node, in memory, against `delegated_mint.rate`; the window is spent. A node tracks at most 65,536 root keys at once: while every tracked root key is inside its window, a root key it does not yet track is refused the same way until one window ends.",
        "Retry after the window.";

    /// `POST /auth/delegate` refused: the encoded token would exceed 4096 bytes (413).
    DELEGATE_TOKEN_TOO_LARGE = 4057, Auth, BenignRecurring, "delegate-token-too-large", "1.6.0", false,
        "Delegated mint refused: the token would be too large",
        "An encoded delegated token above 4096 bytes is refused at mint.",
        "Ask for fewer scopes.";

    /// `/auth/delegate` mint or revoke refused: no delegate signer is available, or it could not sign (503).
    DELEGATE_SIGNER_UNAVAILABLE = 4058, Auth, Actionable, "delegate-signer-unavailable", "1.6.0", false,
        "Delegated credential refused: no delegate signer",
        "No `auth.signing_key` is configured, or the delegate keyset could not sign: the node holds no delegate keys, the keyset refused its claims, or the random source failed. The mint (`POST /auth/delegate`) or the revoke (`DELETE /auth/delegate/<id>`) is answered 503 and nothing is minted or revoked. Verifying a delegated token never reports this code: a token the verifier refuses is answered 401.",
        "Configure `auth.signing_key`. When it is configured and the refusal persists, the node cannot sign: retry, and check the host's entropy source if it recurs.";

    /// `DELETE /auth/delegate/{id}` refused: the store did not take the revoke entry (503).
    DELEGATE_REVOKE_STORE_UNAVAILABLE = 4059, Auth, Actionable, "delegate-revoke-store-unavailable", "1.6.0", false,
        "Delegated token revoke refused: the store is unavailable",
        "A revoke writes one entry to the identity store; the store did not take it, so the token is not revoked.",
        "Restore the core store and retry the revoke.";

    /// RETIRED before 1.6.0 shipped (designer 2A-sec 19:43, RC3): a caller bringing no key is a runtime auth refusal, BUSBAR-4074. The number is kept so a log line from a pre-release build still resolves; it is never reused.
    RETIRED_CALLER_KEY_ABSENT = 3190, Config, Actionable, "caller-key-absent", "1.6.0", true,
        "A caller brought no upstream key on its passthrough carrier — RETIRED",
        "RETIRED. Nothing emits this code: a caller that brings no upstream key on its passthrough carrier is refused at run time as an authentication refusal, reported as BUSBAR-4074. The number is kept so a log line from a pre-release build still resolves to this page; it is never reused.",
        "Nothing emits this code. See BUSBAR-4074.";

    /// `POST /auth/token` refused: self-serve minting is disabled by `auth.policy.self_mint` (403).
    TOKEN_EXCHANGE_SELF_MINT_DISABLED = 4060, Auth, BenignRecurring, "token-exchange-self-mint-disabled", "1.6.0", false,
        "Token-exchange refused: self-serve minting is disabled",
        "A verified identity asked `POST /auth/token` for a self-serve key, but `auth.policy.self_mint` is false. The caller gets a 403 with this code and the admin audit log records `self_serve.mint` as `rejected` on `exchange:<module>#self_mint_disabled`, at most once per principal per 60 seconds (repeats are counted: the next row for that key, written at its next refusal or by itself within two windows, ends its resource in `;suppressed=<n>`, so an exact-match filter on the resource misses those rows; match on the `exchange:<module>#<reason>` prefix). Nothing is minted. Only a caller the data chain verified reaches this refusal.",
        "Nothing, if self-serve minting is meant to be off. To let users mint their own keys, set `auth.policy.self_mint` to true.";

    /// `POST /auth/token` refused: no role of the identity is bound to a group under its identity provider (403).
    TOKEN_EXCHANGE_UNBOUND = 4061, Auth, BenignRecurring, "token-exchange-unbound", "1.6.0", false,
        "Token-exchange refused: no self-serve grant for this identity",
        "A verified identity asked `POST /auth/token` for a self-serve key, but none of its roles is bound under the identity provider that verified it, or the bound role names no `group` to charge. The caller gets a 403 with this code and the admin audit log records `self_serve.mint` as `rejected` on `exchange:<module>#unbound`, at most once per principal per 60 seconds (repeats are counted: the next row for that key, written at its next refusal or by itself within two windows, ends its resource in `;suppressed=<n>`, so an exact-match filter on the resource misses those rows; match on the `exchange:<module>#<reason>` prefix). Nothing is minted. Only a caller the data chain verified reaches this refusal.",
        "Add a role binding with a `group` for the identity's role under that identity provider, or leave the identity without a self-serve key.";

    /// `POST /auth/token` refused: the key the identity would mint is over the mint ceiling (403).
    TOKEN_EXCHANGE_OVER_CEILING = 4062, Auth, BenignRecurring, "token-exchange-over-ceiling", "1.6.0", false,
        "Token-exchange refused: the key would be over the mint ceiling",
        "A verified identity asked `POST /auth/token` for a self-serve key that `auth.policy` does not allow: its TTL, binding mode or scopes exceed the block or per-role mint ceilings. The caller gets a 403 with this code (the ceiling that bit is not named to the caller) and the admin audit log records `self_serve.mint` as `rejected` on `exchange:<module>#over_ceiling`, at most once per principal per 60 seconds (repeats are counted: the next row for that key, written at its next refusal or by itself within two windows, ends its resource in `;suppressed=<n>`, so an exact-match filter on the resource misses those rows; match on the `exchange:<module>#<reason>` prefix). Nothing is minted.",
        "Raise the ceiling in `auth.policy` (`max_ttl`, `binding_modes`, the per-role `mint_ceilings`) if the grant is intended, or narrow the role binding.";

    /// `POST /auth/token` refused: the verified identity's replay claim was already won (401).
    TOKEN_EXCHANGE_REPLAY_LOST = 4063, Auth, Actionable, "token-exchange-replay-lost", "1.6.0", false,
        "Token-exchange refused: the credential was already exchanged",
        "A verified identity's single-use credential had already been claimed by an earlier exchange, so this one is refused. The caller still receives the one uniform unverified 401, so a replay learns nothing about the credential; the node logs this code at WARN at most once per principal per 60 seconds and the admin audit log records `self_serve.mint` as `rejected` on `exchange:<module>#replay_lost`, at most once per principal per 60 seconds (repeats are counted: the next row for that key, written at its next refusal or by itself within two windows, ends its resource in `;suppressed=<n>`, so an exact-match filter on the resource misses those rows; match on the `exchange:<module>#<reason>` prefix).",
        "Nothing for a single replay. Repeated rows for one principal point to a client that exchanges the same credential twice or to a captured credential being replayed; revoke the credential at the identity provider.";

    /// A provider-less self-serve key binding (a 1.5.5 upgrade whose configuration named several self-minting providers) was adopted by the provider that minted through it first.
    SELF_KEY_BINDING_ADOPTED = 4072, Auth, Actionable, "self-key-binding-adopted", "1.6.0", false,
        "A provider-less self-serve key was adopted by the first provider to sign its subject in",
        "A self-serve key carried from 1.5.5 names no identity provider when the 1.5.5 configuration named more than one provider able to mint self keys, because the upgrade cannot tell whose the key was. The first token exchange for the key's subject adopted the key for the identity provider that verified the caller; from then on every other provider is refused for that subject (BUSBAR-4043). The adoption is recorded in the admin audit log as `self_serve.adopt` / `applied` on `subject:<subject>#provider:<provider>`, and this line names the subject and the provider, never the key. It is logged once per adoption.",
        "Nothing, if the provider is the one that subject signed in through on 1.5.5. Otherwise the subject text was claimed by another provider's identity: DELETE /api/v1/admin/keys/{id} for that key, and the subject's next sign-in issues a new key through the right provider. A configuration that names one self-minting provider before the upgrade has that provider stamped on every carried key, so no key is adopted.";
    /// CALLER-KEY rule 7: the key a caller presented on a passthrough member's carrier was refused (by the upstream or the member's outbound auth); the request is answered 401 naming the carrier. Filed Auth (RC3); was BUSBAR-3187.
    CALLER_KEY_REFUSED = 4073, Auth, Actionable, "auth-caller-key-refused", "1.6.0", false,
        "The key a caller brought on its passthrough carrier was refused",
        "A request was routed to a member set whose members are `upstream_credentials: passthrough` (the caller brings its own upstream key), and the key the caller presented on the carrier assembly fixed for it was refused, by the upstream (401 or 403) or by the member's outbound auth. The upstream's own answer is not relayed: the request is answered 401 (`the credential was not accepted`), naming the carrier and never the key, with no Retry-After, and nothing is charged to the member. The walk ends at that member: no other member of the set is tried with the same key. Each refusal is counted (`busbar_caller_credential_refused_total`, cause `refused`) and audited (`egress.caller_credential_refused`, under the caller's verified principal) at most once per member set per minute, with that set's repeats counted.",
        "Have the caller present a valid key for the member's provider on the named carrier. The key is the caller's own: no Busbar setting makes a refused key valid.";

    /// CALLER-KEY rule 7: a Caller-source attempt whose carrier held no key; the request is answered 401 naming the carrier. Filed Auth (RC3); was BUSBAR-3190.
    CALLER_KEY_ABSENT = 4074, Auth, Actionable, "auth-caller-key-absent", "1.6.0", false,
        "A caller brought no upstream key on its passthrough carrier",
        "A request was routed to a member set whose members are `upstream_credentials: passthrough` (the caller brings its own upstream key), but the head held no key on the carrier assembly fixed for it (absent or empty). An empty key is never sent: the request is answered 401 (`authentication required`), naming the carrier, with no Retry-After, and nothing is charged to the member. Each refusal is counted (`busbar_caller_credential_refused_total`, cause `absent`) and audited (`egress.caller_credential_refused`, under the caller's verified principal) at most once per member set per minute, with that set's repeats counted.",
        "Have the caller present its own provider key on the named carrier (`busbar --validate` prints the carrier each passthrough member reads), or use `upstream_credentials: own`.";

    /// A login limiter is disabled by config.
    LOGIN_LIMITER_DISABLED = 4037, Auth, Actionable, "login-limiter-disabled", "1.6.0", false,
        "A login attempt limiter is disabled",
        "`auth.login_limits.per_source.enabled` or `auth.login_limits.global.enabled` is false. That is allowed for a site whose WAF already does this, and logged at every boot and reload so it is never silent. The per-account limiter cannot be disabled.",
        "Re-enable it, or confirm that a WAF in front of busbar rate-limits `POST /auth/token`.";

    /// Credential sign-in is refused because no auth.signing_key is configured to key the login limiter.
    LOGIN_LIMITER_NO_KEY = 4039, Auth, Actionable, "login-limiter-no-key", "1.6.0", false,
        "Credential sign-in refused: no signing key to key the login limiter",
        "The per-account limiter keys accounts with an HMAC derived from `auth.signing_key`, so every node computes the same key over the shared store. No signing key is configured, so busbar refuses each credential sign-in with 503 and does not call the plugin; it never falls back to a per-node random key, which would split the budget silently. Such a deployment cannot issue keys either. Warned once, then at debug.",
        "Configure `auth.signing_key` (`busbar --generate-signing-key`).";

    /// The login attempt limiter could not reach the core store; credential sign-ins are refused (503) without calling the plugin.
    LOGIN_LIMITER_STORE_UNAVAILABLE = 4035, Auth, Actionable, "login-limiter-store-unavailable", "1.6.0", false,
        "Login attempt limiter cannot reach the core store (sign-ins refused)",
        "The per-account limiter keeps its counts in the core store so they hold fleet-wide. The store failed, was absent, or a compare-and-swap could not settle, so busbar fails closed: every credential sign-in answers 503 \"Couldn't reach your provider\" with Retry-After and the login plugin is not called (a sign-in could not finish anyway: issuing the key writes to the same store). Warned on entering the state and logged on recovery.",
        "Restore the core store (`store:`). Sign-ins resume on their own once it answers.";

    /// A credential method's identity provider failed repeatedly; sign-ins to it are answered 503 for a short time without calling it.
    LOGIN_PROVIDER_BREAKER_OPEN = 4040, Auth, Actionable, "login-provider-breaker-open", "1.6.0", false,
        "Credential method held open after repeated provider outages",
        "The login plugin answered `Outage` (directory or IdP unreachable) five times within a minute. busbar answers sign-ins for that method with 503 \"Couldn't reach your provider\" and Retry-After: 30 for 30 seconds, without calling the plugin and without counting the attempts against anyone, so an outage does not throttle every user. Warned each time it opens.",
        "Restore the directory or identity provider the method uses.";

    /// A credential sign-in was refused because its account's failure ceiling is reached.
    LOGIN_THROTTLED_ACCOUNT = 4045, Auth, BenignRecurring, "login-throttled-account", "1.6.0", false,
        "Credential sign-in throttled: the account's failure ceiling is reached",
        "A hosted credential sign-in (`POST /auth/token` with a login cookie) named an account that already has `max_failures` failed attempts inside its failure window, counted fleet-wide in the core store and keyed on an HMAC of the normalised account name (never the name). busbar answered 429 \"Too many sign-in attempts\" with Retry-After and did NOT call the login plugin, so the directory saw no bind. The first refusal per account and window latches and is logged at warn; its audit row (`auth.login_throttled`) is always written, once per account and window, and spends none of the node's budget of 60 rejection rows a minute; when the node's audit latch table is full, each such refusal is logged at warn and its row is written without a latch (so either may repeat within the window), still spending none of that budget, so no number of other accounts' lockouts hides it (their number is bounded by the node's credential submission ceiling). Later refusals in the window log at debug.",
        "None for a single burst: it expires on its own. Repeated refusals for one account are a targeted attack or a user who forgot a password: see BUSBAR-4041. Keep `browser_login.max_failures` x ceil(directory reset window / failure window) below the directory's lockout threshold.";

    /// A credential sign-in was refused because its source address spent its failure or submission budget.
    LOGIN_THROTTLED_SOURCE = 4033, Auth, BenignRecurring, "login-throttled-source", "1.6.0", false,
        "Sign-in throttled (credential form or redirect start)",
        "One client source (an IPv4 address, or an IPv6 /64 with /48 and /32 aggregates) spent its per-source budget inside the window: on the credential form, the failure ceiling or the submission rate (typically one client spraying many usernames); on a redirect sign-in start, the submissions a minute that starts share with credential form submissions. busbar answered 429 with Retry-After without calling the login plugin. The first refusal per source and window latches and is logged at warn; its audit row (`auth.login_throttled`) is written within the node's budget of 60 rejection rows a minute, and a row over that budget is counted in the `auth.login_throttled.suppressed` summary instead. Later refusals in the window log at debug.",
        "None for a single client. If every user arrives from one address (an ingress or load balancer), configure `client_address.trusted_proxies` so busbar sees the real client address.";

    STORE_COMMIT_FENCED_IN_DOUBT = 1011, Durability, Actionable, "store-commit-fenced-in-doubt", "1.6.0", false,
        "A store commit whose earlier send may have applied was fenced on retry",
        "A slotted commit lost its reply, and its retry found the writer's epoch no longer admitted (the writer was closed, which also deleted its slot rows). Whether the earlier send applied cannot be decided automatically, so the operation is held for reconciliation instead of being assumed either way.",
        "Reconcile the named operation against the store's records before reusing its effects. This follows a writer closure (shutdown, or another node taking over the store writer) while a commit was in doubt.";

    STORE_INFLIGHT_EXHAUSTED = 1010, Durability, Actionable, "store-inflight-exhausted", "1.6.0", false,
        "Store in-flight queue exhausted: new store writes are refused until slots free up",
        "Every pending-operation slot of this writer is held, so new store commits answer Overloaded and money-path arrivals are refused with DurabilityUnavailable. Emitted when exhaustion starts and again when it ends, with the in_doubt, resolved_uncollected and reconcile counts of the held slots.",
        "store unreachable or slow (in_doubt); a domain not collecting answers (resolved_uncollected, a bug); operator reconciliation pending (reconcile). See the busbar_store_slots gauge.";

    STORE_SELF_FENCED_AMBIGUOUS = 1013, Durability, Actionable, "store-self-fenced-ambiguous", "1.6.0", false,
        "A self-fenced store commit's readback could not decide whether it applied",
        "An administrative commit that can apply at most once lost its reply, and the readback of its witness and predicates could not prove it applied or prove it never will (a record moved past both values, a domain predicate could return to its expected value, or the store refused a predicate that holds). It is held for reconciliation instead of being assumed.",
        "Reconcile the named administrative step (boot registration, writer transition, first start or migration step) against the store before retrying it.";

    STORE_SLOT_INVARIANT = 1012, Durability, Actionable, "store-slot-invariant", "1.6.0", false,
        "A live store commit was answered STALE: the slot queue invariant was broken",
        "The store reported that a later sequence of this commit's slot was already evaluated. A live attempt holds its slot, so this means the slot was leased twice or the store's slot row is wrong. Nothing was applied by this send; an in-doubt attempt is held for reconciliation.",
        "This is a bug in the slot facade or the store plugin. Capture the log line (writer, slot) and file a bug; reconcile any held operation.";

    STORE_TIME_GUARD_INCONSISTENT = 1014, Durability, Actionable, "store-time-guard-inconsistent", "1.6.0", false,
        "The store answered an inconsistent time-guard failure",
        "The store reported a time-guard failure whose observation came from another clock authority, or whose time the commit's guard permits, or for a commit with no guard. That is a store fault; retrying would replay the same recorded verdict, so the operation is held for reconciliation.",
        "Check the store plugin and its clock authority. Capture the log line (store, writer, slot, observed authority and time, the guard) and reconcile the held operation.";

    /// RETIRED in 1.6.0: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    CONFIG_LEGACY_OVERLAY_NOT_IMPORTED = 3027, Config, Fatal, "config-legacy-overlay-not-imported", "1.6.0", true,
        "A 1.5.5 file overlay held settings this Store had not imported — RETIRED",
        "RETIRED. Nothing emits this code: serving no longer checks for a 1.5.5 file overlay. The first boot of a 1.5.5 config folds the overlay 1.5.5 read into config.yaml, keeps both originals as `.1.5.5` backups, and a migrated config never reads it again. The number is kept so an old log line still resolves to this page.",
        "Nothing emits this code. Start busbar on the 1.5.5 config.yaml; the boot folds its overlay. See docs/migration-1.6.md.";

    /// RETIRED in 1.6.0: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    CONFIG_LEGACY_OVERLAY_NOT_READ = 3028, Config, Actionable, "config-legacy-overlay-not-read", "1.6.0", true,
        "A 1.5.5 overlay input was not read — RETIRED",
        "RETIRED. Nothing emits this code: serving no longer looks for 1.5.5 overlay inputs. The first boot of a 1.5.5 config handles them once, in the upgrade, and reports what it did. The number is kept so an old log line still resolves to this page.",
        "Nothing emits this code. See docs/migration-1.6.md.";

    /// RETIRED in 1.6.0: nothing emits it. `plaintext: true` is refused on every destination entry, exact or not.
    CONFIG_PLAINTEXT_ENTRY_NOT_EXACT = 3144, Config, Fatal, "config-plaintext-entry-not-exact", "1.6.0", true,
        "A plaintext destination entry is not an exact host or IP — RETIRED",
        "RETIRED. Nothing emits this code: `plaintext: true` on an `outbound.tls.destinations` entry is refused on every entry, an exact host or IP included, naming its replacement: the instance's `insecure_transport: { accept: plaintext, reason: \"...\" }`.",
        "Nothing emits this code. Remove `plaintext` from the destination entry and set `insecure_transport` on the instance that needs cleartext. See BUSBAR-3163.";

    /// An outbound proxy is configured: the guard judges names, and addresses where they resolve locally.
    CONFIG_PROXY_DELEGATES_ADDRESS_CHECK = 3149, Config, BenignRecurring, "config-proxy-delegates-address-check", "1.6.0", false,
        "Outbound connections go through a proxy",
        "HTTP(S)_PROXY / ALL_PROXY is set. busbar judges every target's name, and when the name resolves locally it judges every address it answers and refuses a private or metadata answer even behind the proxy. A name that does not resolve locally is reached through the proxy's own resolution, so the address check is delegated to the proxy for it. One line at boot (proxy endpoint redacted, NO_PROXY) and one audit record. Trust anchors are selected by the target, never by the proxy hop.",
        "Nothing, if the proxy is yours. Make sure the proxy enforces your egress policy for names it resolves.";

    /// One accepted `outbound.tls` trust anchor, or the base set loaded, with its fingerprint (info).
    CONFIG_TLS_ANCHOR_ACCEPTED = 3138, Config, BenignRecurring, "config-tls-anchor-accepted", "1.6.0", false,
        "An outbound.tls trust anchor was accepted",
        "Logged once at boot for each operator trust anchor busbar accepted (SHA-256 of the DER certificate, subject, issuer, notAfter, and the scope: `global` or the destination entry), and once for the base set (`roots`: its count and a SHA-256 over the sorted set, and the bundle path for `system`). Each accepted anchor also writes one `config.tls_trust_anchor` audit record.",
        "Nothing to do. Compare the fingerprints with the CAs you intended to trust.";

    /// An `outbound.tls` trust anchor expires within 30 days.
    CONFIG_TLS_ANCHOR_EXPIRING = 3139, Config, Actionable, "config-tls-anchor-expiring", "1.6.0", false,
        "An outbound.tls trust anchor expires within 30 days",
        "An operator trust anchor's notAfter is within 30 days. The warning is logged at boot and repeated once a day by the hourly trust-store sweep. When the anchor expires, the sweep withdraws it from new connections (BUSBAR-5048) and the next boot refuses it (BUSBAR-3137).",
        "Rotate the CA: list the new CA beside the old one, restart, then remove the old one once every server presents a chain to the new CA.";

    /// An `outbound.tls` trust anchor fails boot validation.
    CONFIG_TLS_ANCHOR_INVALID = 3137, Config, Fatal, "config-tls-anchor-invalid", "1.6.0", false,
        "An outbound.tls trust anchor is not a usable CA",
        "A trust anchor listed under `outbound.tls.trust_anchors` or `outbound.tls.destinations[].trust_anchors` was refused at boot: it could not be read, does not parse as PEM, holds no certificate or holds a private key, is not an X.509 v3 CA (`basicConstraints CA:TRUE`, and `keyCertSign` when `keyUsage` is present), is not yet valid (more than five minutes before `notBefore`) or has expired, or rustls does not accept it. busbar refuses to boot rather than open connections with a trust set the operator did not intend. The line names the key, the index, the source (file, env or inline) and the destination it scopes; never the certificate bytes.",
        "List the CA that issued the server's certificate (not the server's own certificate), as a PEM file, environment variable or inline PEM. Rotate an expired CA before restarting. A self-signed server certificate (`CA:FALSE`) is not a trust anchor: issue the server a certificate from a CA you control and list that CA.";

    /// `roots: system` dropped certificates from the OS bundle (expired, not a CA, unreadable).
    CONFIG_TLS_BASE_ROOTS_DROPPED = 3147, Config, Actionable, "config-tls-base-roots-dropped", "1.6.0", false,
        "System CA bundle entries were not used",
        "With `outbound.tls.roots: system`, certificates in the operating system's CA bundle that are expired, are not CA certificates, or do not parse are not used as trust anchors. One warning at boot carries the count and the first reason. Operating-system bundles routinely carry such entries, so the boot continues.",
        "Usually nothing. If a CA you rely on is in the count, update the base image's ca-certificates package or list the CA under `outbound.tls.trust_anchors`.";

    /// An `outbound.tls.destinations` entry is malformed (match, pin, client identity or shape).
    CONFIG_TLS_DESTINATION_INVALID = 3148, Config, Fatal, "config-tls-destination-invalid", "1.6.0", false,
        "An outbound.tls destination entry is invalid",
        "An `outbound.tls.destinations` entry was refused at boot: its `match` is not a host, `*.domain`, IP or CIDR; a `pin_spki_sha256` is not `sha256/<base64>` of 32 bytes; its `client_identity` certificate or key cannot be read or do not belong together. The line names the index and the key, never key material.",
        "Correct the entry. Client identity keys are read by core from a file or environment variable and are never handed to a plugin.";

    /// No trust anchor applies: `roots: none` with nothing listed, or an empty system bundle.
    CONFIG_TLS_TRUST_EMPTY = 3140, Config, Fatal, "config-tls-trust-empty", "1.6.0", false,
        "No trust anchor applies to a TLS destination",
        "`outbound.tls.roots: system` found no usable certificate in the operating system's CA bundle (refused at boot), or `outbound.tls.roots: none` is set and a TLS dial matched neither a global trust anchor nor a destination entry listing one (the dial is refused; a pinned destination is refused the same way, never a panic). busbar never opens a TLS connection it cannot verify.",
        "Install the distribution's ca-certificates package or set SSL_CERT_FILE for `roots: system`; with `roots: none`, list the CA under `outbound.tls.trust_anchors` or a matching `outbound.tls.destinations` entry; or use `roots: bundled` (the default).";

    /// RETIRED in 1.6.0: nothing emits it. A plaintext dial that is not admitted is refused at the dial as BUSBAR-5051.
    CONFIG_PLAINTEXT_NOT_ADMITTED = 3141, Config, Actionable, "config-plaintext-not-admitted", "1.6.0", true,
        "Plaintext is not admitted to this destination — RETIRED",
        "RETIRED. Nothing emits this code: plaintext is no longer admitted by a `plaintext: true` destination entry, and a cleartext dial without the instance's `insecure_transport: { accept: plaintext }` (including loopback) is refused at the dial as BUSBAR-5051 (verdict `plaintext`). A declared endpoint that needs plaintext without that acceptance is refused at load as BUSBAR-3160.",
        "Nothing emits this code. See BUSBAR-5051 and BUSBAR-3160.";

    /// A plugin instance declares an endpoint that would be dialled without TLS and has no `insecure_transport` acceptance.
    CONFIG_PLAINTEXT_ENDPOINT_REFUSED = 3160, Config, Fatal, "config-plaintext-endpoint-refused", "1.6.0", false,
        "A plugin instance would connect without TLS",
        "At `check`, a plugin instance declared an endpoint busbar would dial without TLS (a TCP, `http://` or unix-socket destination with no TLS) and the instance has no `insecure_transport` acceptance for it. Verified TLS is the default. Plaintext requires the instance's explicit acceptance even for loopback and unix sockets; `accept: unverified_tls` alone does not admit plaintext. The configuration is refused before any connection is opened.",
        "Turn on TLS for the connection and make the server's certificate verifiable (a CA under `outbound.tls.trust_anchors`, or a pin under `outbound.tls.destinations`); or, if verified TLS is not possible, add `insecure_transport: { accept: plaintext, reason: \"<why this is acceptable>\" }` to the instance's block.";

    /// A plane seat or plugin instance runs with an `insecure_transport` acceptance.
    CONFIG_INSECURE_TRANSPORT_ACCEPTED = 3162, Config, Actionable, "config-insecure-transport-accepted", "1.6.0", false,
        "A plugin instance runs with insecure_transport accepted",
        "An instance's `insecure_transport` acceptance admits plaintext, unverified TLS or both to the destinations the line names. Anything sent to them, credentials included, can be read and altered by anyone who can intercept the network path. The acceptance is recorded as a `config.insecure_transport_accepted` audit row.",
        "Remove the instance's `insecure_transport` once the server offers verifiable TLS.";

    /// An `insecure_transport` acceptance is malformed, names an unknown key, or covers nothing the instance declares.
    CONFIG_INSECURE_TRANSPORT_INVALID = 3163, Config, Fatal, "config-insecure-transport-invalid", "1.6.0", false,
        "An insecure_transport acceptance is invalid",
        "An `insecure_transport` block was refused at load: it is not a map, its `accept` list is empty, repeated or names an unknown value (the values are `plaintext` and `unverified_tls`), it names a key other than `accept` and `reason`, its `reason` is missing or unusable, or none of the instance's declared endpoints needs the acceptance. The line names the path and the key.",
        "Fix or delete the block. `accept` takes `plaintext`, `unverified_tls` or both, once each, with a `reason`; an acceptance an instance does not need is refused, so remove it.";

    /// A plugin instance asks for private reach (operator infrastructure or loopback) to a host no endpoint setting the operator wrote names.
    CONFIG_PRIVATE_REACH_UNNAMED = 3164, Config, Fatal, "config-private-reach-unnamed", "1.6.0", false,
        "A plugin instance asks to reach a private host its settings do not name",
        "At `check`, a plugin instance declared an endpoint in a private-reach egress class (operator infrastructure, or loopback allowed), and no value the operator wrote at one of the module's declared `fetch` endpoint settings names that host and port, or such a setting names a host without a port. Only those settings count: a value anywhere else in the instance's settings, a `browser-redirect` setting, a default the plugin fills in and a value a dropped-in secret plugin produces grant nothing. The configuration is refused before any connection is opened; the line names the instance, its module and (for a missing port) the setting, never the host. Each refusal writes one `plugin.private_reach_refused` audit row per instance per minute. `busbar --validate` prints, per instance, which setting grants private reach to which host.",
        "Write the host the instance must reach, with its port, in the endpoint setting the module documents for it: state the port, as `host:port` or as a URL with its port (only an http, https, ws or wss URL may leave its default port). If you did not expect this instance to reach a private address, do not run it: the module asked for a destination you did not give it.";

    /// A plugin instance runs with a `private_reach` lift.
    CONFIG_PRIVATE_REACH_GRANTED = 3165, Config, Actionable, "config-private-reach-granted", "1.6.0", false,
        "A plugin instance runs with private_reach",
        "An instance's `private_reach` lets its dials to the origins the line names reach a private or loopback address. Cloud-metadata addresses, obfuscated address encodings and every other origin stay refused, and each dial's resolved addresses are judged again, so a name that later resolves to a metadata address is still refused. The grant is recorded as a `config.private_reach_granted` audit row at every boot and kept reload, and each lifted dial is counted in `busbar_egress_private_reach_total`.",
        "Remove the instance's `private_reach` once it no longer needs to reach a private host.";

    /// A `private_reach` list is malformed, or names an origin the instance does not declare.
    CONFIG_PRIVATE_REACH_INVALID = 3166, Config, Fatal, "config-private-reach-invalid", "1.6.0", false,
        "A private_reach entry is invalid",
        "A `private_reach` list was refused: it is not a list of text, an entry is neither an exact origin `https://host[:port]`, a database or directory origin `tcp://host:port`, nor the loopback any-port form (`http(s)://localhost:*`, `http(s)://127.0.0.1:*`, `http(s)://[::1]:*`) (a path, a trailing `/`, a query, userinfo, any other wildcard, a CIDR or an IP range is refused), an `http://` entry names a host that is not loopback, an origin is repeated, or (at the instance's `check`) an entry is not the origin of a FETCH or OPEN endpoint the instance declares. The line names the path, or the instance, its module and the entry.",
        "Write each entry as the exact origin the instance declares, `https://host:port` (or `tcp://host:port` for a database or directory connection), once; use `http://` only for a loopback host, beside an `insecure_transport` acceptance, and the any-port form only for loopback. Remove an entry the instance does not declare.";

    /// An `outbound.tls.destinations` wildcard covers a single label.
    CONFIG_WILDCARD_OVER_PUBLIC_SUFFIX = 3145, Config, Fatal, "config-wildcard-over-public-suffix", "1.6.0", false,
        "A destination wildcard is too wide",
        "An `outbound.tls.destinations` `match` is a wildcard over a single label (for example `*.com` or `*.internal`), which would scope the entry's CAs, pins or identity to names nobody named. Public-suffix-list wildcards (for example `*.co.uk`) are not detected in 1.6.0.",
        "Name the domain you own: `*.corp.example.com`.";

    /// A used config word, section or style is declared differently by what admission (or the
    /// Store's plugin version pins) gives than by the grammar the configuration was read under.
    CONFIG_GRAMMAR_CHANGED = 3170, Config, Fatal, "config-grammar-changed", "1.6.0", false,
        "A configuration word, section or style changed its owner after it was read",
        "The configuration was read under the grammar its admitted modules declared at that moment. A secret shorthand word, a core grammar role, a plane section or an outbound auth style the configuration uses is declared differently by what admission now gives (plugins.dir changed after the read), or by the Store's plugin version pins at boot, or would be at the next start after a pin. Busbar refuses rather than read a value under one declaration and resolve it under another: a reload or apply is refused and the running generation keeps serving, a boot exits, and a pin is not written. The message names the item and both owners with their files. A module upgraded with an equal declaration never refuses, and an item the configuration does not use never refuses.",
        "Reload (or restart) to read the configuration again. At boot, make config.yaml's plugins: block admit the same module, write the canonical `{ module: ..., settings: ... }` reference, or start once with --config-only and remove the pin with POST /api/v1/admin/plugins/rollback.";

    /// A configuration key that is reserved or retired was written.
    CONFIG_RESERVED_KEY = 3171, Config, Fatal, "config-reserved-key", "1.6.0", false,
        "A reserved configuration key was written",
        "A key busbar reserves or has retired was written in config.yaml or in an admin configuration publication. It is refused by name before the document is read, rather than with the generic unknown-field error, so the reason and the remedy are stated. Another unknown key keeps the generic error.",
        "Remove the key the message names. For `plugins.trust.operator`: 1.6.0 operator plugins must be first-party signed, so there is no operator trust setting to write."
        => config_reserved_key(detail) "{detail}",
        example "plugins:\n  trust:\n    operator: my-publisher",
        detail "plugins.trust.operator: reserved; 1.6.0 operator plugins must be first-party signed (Q13)";

    /// A root listener would serve plaintext without its explicit acceptance (#359 SEC-L1).
    CONFIG_PLAINTEXT_LISTENER = 3172, Config, Fatal, "config-plaintext-listener", "1.6.0", false,
        "A listener would serve plaintext without an acceptance",
        "The data listener (`listen`) or the admin listener (`admin_listen`) is not bound only to loopback and has no TLS (`tls:` / `admin_tls:`) and no explicit acceptance to serve in the clear, or an acceptance is written beside TLS. Anything sent to such a listener, credentials included, can be read and altered on the network path. A listener bound only to a loopback address (127.0.0.0/8, `[::1]`) serves this host alone: it needs no acceptance and the boot warns once that it serves in the clear. A host name (`localhost` included), `0.0.0.0`, `[::]` and every other address is judged as not loopback. The upgrade from 1.5.5 writes the acceptance, with a reason saying so, for each listener 1.5.5 served to the network without TLS, and reports it under this code. A Store overlay cannot set an acceptance; an overlay that sets TLS makes a file acceptance inert, and the boot warns that it can be removed.",
        "Add `tls:` (or `admin_tls:`) with a certificate and key, bind the listener to a loopback address, or, to serve it to the network in the clear deliberately, write `listen_insecure_transport: { accept: [plaintext], reason: \"...\" }` (or `admin_listen_insecure_transport:`) with your real reason in config.yaml. A listener that has TLS takes no acceptance. An acceptance the upgrade wrote keeps 1.5.5's behaviour: replace it with TLS."
        => config_plaintext_listener(detail) "{detail}",
        example "listen: 0.0.0.0:8080",
        detail "`listen` 0.0.0.0:8080 has no TLS and no acceptance: it would serve plaintext, so anything sent to it, credentials included, could be read and altered on the network path; add `tls:` (cert and key), or to serve it in the clear deliberately add `listen_insecure_transport: { accept: [plaintext], reason: \"<why>\" }` with your real reason. A listener bound only to a loopback address (127.0.0.0/8, [::1]) needs no acceptance; a host name, 0.0.0.0, [::] or any other address does";

    /// An outbound dial was refused (destination guard, plaintext rule or trust store).
    EGRESS_DIAL_REFUSED = 5051, Proxy, BenignRecurring, "egress-dial-refused", "1.6.0", false,
        "An outbound dial was refused",
        "busbar refused an outbound connection: the destination guard refused the host or an address it answered, plaintext was not admitted to it (verdict `plaintext`: not covered by the instance's `insecure_transport: { accept: plaintext }`, even on loopback), or no trust anchor applies (BUSBAR-3140). The line carries the verdict, the class, the host, the owning plugin and need; the line and its `egress.dial_refused` audit record (`dest:<host>:<reason>:suppressed=<n>`) are written at most once a minute per host and reason, within one budget of 1024 BUSBAR-5047 and BUSBAR-5051 records a minute; every repeat held in between is counted and stated on the next as `suppressed=<n>`, and what no host's own record states (the count a host holds once its minute is over, or at shutdown, and the records the budget refused) is written in one `dest:*` summary record with `suppressed=<n>` and `over_budget=<n>`.",
        "For a private registration target, set allow_private on that declared registration. For a provider on a private or loopback address, set the provider's allow_private: true in config.yaml (writing its base_url is not consent). For a plugin instance (an identity provider, secrets service, store, exporter or hook), list the origin it dials in that instance's private_reach: https://host[:port], http:// on loopback only, or tcp://host:port for a database or directory. Use TLS and configure its CA under outbound.tls when needed; metadata and strict OPEN_WEB checks remain enforced.";

    /// The host's own outbound framer could not render the request before any answer.
    EGRESS_LOCAL_FRAMER_FAILED = 5052, Proxy, Actionable, "egress-local-framer-failed", "1.6.0", false,
        "The local egress framer failed",
        "The engine's local outbound framer could not render the request before any answer. The log identifies the member set, member and framing fault. The request is refused as an internal error without charging member health.",
        "Inspect the framing fault and the named member set and member in the log. Report a reproducible local framing failure with the engine version and request shape, excluding credentials and secret content.";

    /// An `outbound.tls` trust anchor expired at runtime and was withdrawn.
    EGRESS_TLS_ANCHOR_EXPIRED_WITHDRAWN = 5048, Proxy, Actionable, "egress-tls-anchor-expired-withdrawn", "1.6.0", false,
        "An expired trust anchor was withdrawn",
        "The hourly trust-store sweep found an operator trust anchor past its notAfter and withdrew it from new connections (audited as `egress.tls_anchor_withdrawn`). A dial whose matching destination entry has no anchor left is refused. Connections already open are unaffected.",
        "Rotate the CA, list the new one, and restart.";

    /// An `outbound.tls` anchor file changed on disk since boot.
    EGRESS_TLS_ANCHOR_FILE_CHANGED = 5049, Proxy, Actionable, "egress-tls-anchor-file-changed", "1.6.0", false,
        "A trust anchor file changed; restart to apply",
        "The hourly trust-store sweep found that a trust anchor file's contents differ from what busbar loaded at boot (for example cert-manager trust-manager rotated the bundle). The trust store is boot-time, so the change is not applied until restart. Logged once per change and audited as `egress.tls_anchor_file_changed`.",
        "Restart busbar to apply the new anchors (validate first).";

    /// An outbound TLS handshake failed certificate or key-pin verification.
    EGRESS_TLS_VERIFICATION_FAILED = 5047, Proxy, Actionable, "egress-tls-verification-failed", "1.6.0", false,
        "An outbound TLS connection failed verification",
        "The far end's certificate or key did not verify: unknown issuer, wrong host name, expired, or a key that is not the pinned one. Each refused handshake writes this line and exactly one durable `egress.tls_verification_failed` audit record, whose resource is `dest:<host:port>:trigger=<word>:matched=<entries>:anchors=<fingerprints>:suppressed=<n>`: the dialled host, the trigger (`pin_mismatch`, `name_mismatch`, `unknown_issuer` or `other`), the `outbound.tls.destinations` entries that matched (`-` for none), the fingerprints of the operator anchors in force (`roots` for none), and the repeats held since the previous record. The line carries the same fields and the reason (at most 256 characters, control and bidi characters escaped). Both are limited to one a minute per host and trigger, and every BUSBAR-5047 and BUSBAR-5051 record together to one budget of 1024 a minute; every repeat held is counted and stated on its host's next record as `suppressed=<n>`, and what no host's own record states (the count a host holds once its minute is over, or at shutdown, and the records the budget refused) is written in one `dest:*` summary record with `suppressed=<n>` and `over_budget=<n>`. Neither carries the certificate body, the peer's key or any part of the caller's request. A protocol fault, a dropped connection or an alert from the far end writes neither. Certificate verification is required by default. An instance may explicitly accept `unverified_tls` through a valid `insecure_transport` block (BUSBAR-3162 and BUSBAR-3163); that acceptance applies only to its own connections.",
        "List the CA that issued the server's certificate under `outbound.tls.destinations` for that host (or `trust_anchors` for a corporate root), fix the server's certificate, or update the pin.";

    /// A process that owned an unpublished first start could not retire its writer on exit; the next start waits the stall window.
    FIRST_START_EXIT_RETIRE_FAILED = 9018, Boot, Actionable, "first-start-exit-retire-failed", "1.6.0", false,
        "First start not handed over on exit (the next start waits)",
        "This process owned an unpublished first start and exited, but retiring its writer row did not complete within the exit budget (5 s), was refused, or its outcome is unknown. The next start of this dataset waits up to the named window before it takes over, as after a crash.",
        "Check the store's health. Keep the next start running for at least the named window so it can take over; restarting it early resets the wait.";

    /// A process that owned an unpublished first start retired its own writer on exit, so the next start takes over at once.
    FIRST_START_EXIT_RETIRED = 9017, Boot, Actionable, "first-start-exit-retired", "1.6.0", false,
        "First start handed over on exit (writer retired)",
        "This process owned an unpublished first start and exited before publishing it (a boot refusal, a signal, or a one-shot command), so it retired its own writer row on the way out. The birth record is unchanged; the next start of this dataset, here or on another replica, takes over at once with no wait.",
        "None for the hand-over. Fix the reason the process exited, which is printed just before this line.";

    /// A waiting process sees another writer's unpublished first start of the same dataset and waits for it.
    FIRST_START_WAITING = 9013, Boot, Actionable, "first-start-waiting", "1.6.0", false,
        "Waiting on another writer's first start of this dataset (no listener bound yet)",
        "Another process owns this dataset's first start and has not published it, and its progress rows (birth record, writer row, R0 progress row) changed within the stall window, so this process waits instead of retiring it. It binds no listener while it waits. The line names the owner's writer id, how long ago its progress last changed and when this process takes over if nothing changes. A restart resets the wait.",
        "Let it wait: it is admitted once the owner publishes, or takes over once the owner stops making progress for the window. Do not stop or restart it before the named takeover time; give the supervisor a startup budget of at least 200 + 105 x P seconds (P = conditional-records planes), see docs/operations.md First start with several replicas.";

    /// The shutdown drain ended without retiring the writer (deadline, undrained custody, or a refused retirement).
    SHUTDOWN_DRAIN_INCOMPLETE = 9019, Boot, Actionable, "shutdown-drain-incomplete", "1.6.0", false,
        "Shutdown drain incomplete (the writer was not retired; exit 75 or 70)",
        "The process stopped serving but did not retire its store writer, and cause says where it stopped: the export producers or their pumps did not quiesce (cause=export_producers); export observations were not confirmed or their retry worker did not stop (cause=export_observations); the final batch was not applied, its driver failed or it reached the deadline, or money tails stayed uncommitted after it or were handed after it (cause=final_flush); the drain budget ran out or a second signal arrived, including while the retirement was still unconfirmed (cause=deadline); requests, governed units or persistence were still unsettled at their cut (cause=undrained); or the store refused the retirement (cause=retire_refused). Nothing in flight was cancelled. The exit status is 75 when every completed request's spend is in durable custody (running streams were cut) and 70 when some completed spend is not; each unsettled item is printed on stderr. The writer stays open until its lease lapses and the next start closes it.",
        "Read the cause and the stderr lists. For cause=deadline on a slow store, raise the drain budget or fix the store's latency. For final_flush, check the store's health: spend the final batch did not apply makes the exit 70. For export_producers or export_observations, check the export sinks the stderr lines name. A 70 exit lists the unpersisted spend as evidence: correct it through the audited admin correction path once the store is back.";

    /// Some completed spend was not in durable custody at a non-retired exit.
    SHUTDOWN_SPEND_UNPERSISTED = 9020, Boot, Actionable, "shutdown-spend-unpersisted", "1.6.0", false,
        "Completed spend not in durable custody at exit (exit 70)",
        "At a shutdown that could not retire the writer, at least one finished request's spend was not persisted, or its write was still unconfirmed. Each item is printed on stderr with its identity and amounts, as evidence; busbar never imports it on the next start, because an import can double-spend.",
        "Restore the store, then reconcile the listed items through the audited admin correction path. Find why the drain could not persist them (store outage or latency at shutdown).";

    /// Governed admission is refused while the gateway drains.
    GOVERNED_ADMISSION_PAUSED = 8030, Governance, Actionable, "governed-admission-paused", "1.6.0", false,
        "Governed admission paused (the gateway is draining)",
        "New governed requests are refused with a 503 because the gateway is shutting down (cause=drain, reason drain, retry on another instance). Running requests and streams are never refused, and every refusal is audited on its unit. Logged once, when the drain closes governed admission.",
        "Route traffic to another instance until this one restarts.";

    /// Readiness reason: the process is shutting down.
    READINESS_STOPPING = 9027, Boot, Actionable, "readiness-stopping", "1.6.0", false,
        "Not ready: the process is shutting down",
        "/readyz answers 503 and GET /info readiness names this reason from the moment the shutdown began (since_ms). Listeners keep serving running requests until the drain ends; liveness is unaffected.",
        "Route new traffic to another instance until this one restarts.";

    /// Readiness reason: the listener serves without the root's probe inputs bound.
    READINESS_UNBOUND = 9028, Boot, Actionable, "readiness-unbound", "1.6.0", false,
        "Not ready: the root has not bound this process's readiness inputs",
        "/readyz answers 503 and GET /info readiness names this reason while the root has not yet bound the durability service the probes read (boot has not finished).",
        "Wait for boot to finish. If it persists, read the boot log for the step that did not complete.";

    /// The store still holds per-unit custody a pre-release 1.6.0 build left unsettled; the boot refuses.
    STORE_PRERELEASE_CUSTODY = 9029, Boot, Fatal, "store-prerelease-custody", "1.6.0", false,
        "Store holds unsettled spend from a pre-release 1.6.0 build (boot refuses to start)",
        "At boot the store holds per-unit custody records that only a pre-release 1.6.0 build writes: unit checkpoints of governed requests whose spend was never settled (busbar.unitcp.v1), recovery records of usage, metering or an admin correction whose ledger write was never decided (busbar.recover1), or fleet cap records (busbar.fleetcap1). A fleet cap record of a pre-release format refuses boot the same way. This release commits spend in the audit log's group commit and cannot read or settle those records, and dropping them would lose billed counts, so the boot REFUSES to start. A 1.5.5 store holds none of them, and pre-release stores are not supported. Settled history does not trip this check: a removed checkpoint, a recovery record whose ledger receipt is present, and the ledger's receipts themselves.",
        "Start this release on a fresh store. To keep the store's spend instead, start the pre-release build that wrote it, let it settle its units (resolving any operation it reports as awaiting a verdict) and stop it gracefully, then start this release. This is a deliberate boot refusal, not a crash."
        => store_prerelease_custody(count, namespace) "this store was written by a pre-release 1.6.0 build and holds {count} unsettled records in {namespace}; pre-release stores are not supported: start from a fresh store, or start the build that wrote it, let it settle and stop it gracefully, then start this release",
        example "busbar --config /etc/busbar/config.yaml",
        detail "this store was written by a pre-release 1.6.0 build and holds 3 unsettled records in busbar.unitcp.v1; pre-release stores are not supported: start from a fresh store, or start the build that wrote it, let it settle and stop it gracefully, then start this release";

    /// Readiness reason: governance is configured but no durability journal serves it.
    READINESS_DURABILITY_ABSENT = 1015, Durability, Actionable, "readiness-durability-absent", "1.6.0", false,
        "Not ready: governed admission has no durability journal",
        "Governance is configured but this process bound its probes without a durability journal, so no governed request could be settled. /readyz answers 503 and GET /info readiness names this reason from the time the probes were bound (since_ms).",
        "Configure the store so the durability journal opens, then restart.";

    /// Readiness reason: the durability journal refuses money-bearing work.
    READINESS_JOURNAL_REFUSES_MONEY = 1016, Durability, Actionable, "readiness-journal-refuses-money", "1.6.0", false,
        "Not ready: the durability journal refuses money-bearing work",
        "The durability journal refuses to stage spend (the store's in-flight queue is exhausted, or its flush is stalled or over its budget). /readyz answers 503 and GET /info readiness names this reason with the time the refusal began (since_ms).",
        "Check the store's latency and availability; readiness returns once the journal stages again.";

    /// The store refused a durability journal commit group with no effect; the journal sends it again
    /// on every flush and does not advance until it is accepted (M16).
    JOURNAL_GROUP_REFUSED = 1019, Durability, Actionable, "journal-group-refused", "1.6.0", false,
        "The store refused a journal commit with no effect; the journal waits on it",
        "The store refused a group of durability journal records with no effect: nothing was applied, no record is lost or written twice, and the journal sends the same group again on every flush. Until the store accepts it the journal does not advance, and once its flush has stalled past the stall limit money-bearing work is refused (BUSBAR-1016). The line names the node; the kind of refusal (size: the encoded commit request is larger than the request bound the store declares, so it was not sent; refused: the store refused it, for example a store instance that accepts less than the bound it declares; overloaded: the store was busy or not attached; fenced or stale: this writer's authority or its queue slot moved); the bound the store declares (declared); the encoded size of the refused request (encoded); the runs in the group; and how many groups were refused since the journal opened (refused). It is reported once per run of refusals; the next group the store applies re-arms it.",
        "For size or refused, the store must accept every request up to the bound it declares: raise the store's request size limit, or correct the bound its plugin declares. For overloaded, check the store's health and availability. For fenced, another writer took over this dataset; see the store's writer lines. If it repeats and the stall does not clear, keep the log lines and the store as evidence.";

    /// The node's persisted stable identity file does not read: boot refuses rather than mint another.
    NODE_IDENTITY_UNREADABLE = 1049, Durability, Fatal, "node-identity-unreadable", "1.6.0", false,
        "The node's persisted identity does not read (boot refuses to start)",
        "The node keeps its stable identity in the file `node-identity` in its data directory (`BUSBAR_DATA_DIR`), written at its first boot and read at every later one; the audit chain is named by the stable identity, so a restart continues it. The file exists but is not one this build wrote (wrong size, wrong header or a failed check), cannot be read, or could not be written at the first boot. Minting a new identity in its place would start a second chain for the same node and hide where the first one ended, so the boot REFUSES to start. The file is left as found.",
        "Restore the file from the node's backup and restart. If the node's identity is truly lost, delete the file to start this node as a new node: its earlier audit chain then ends where it ended and is not continued. A file that could not be written points at the data directory's permissions or disk. This is a deliberate boot refusal, not a crash.";

    /// A second live incarnation booted with a stable node identity another live incarnation holds.
    NODE_IDENTITY_FORKED = 1056, Durability, Fatal, "node-identity-forked", "1.6.0", false,
        "Another live process already runs as this node (boot refuses to start)",
        "At boot each process claims its stable node identity in the Store, in the same commit that allocates its incarnation. The claim is held by another incarnation of the same identity that has not stopped and whose lease is unexpired: two processes are running as one node, which would fork its audit chain, so this boot REFUSES to start. The usual cause is a copied data directory (`BUSBAR_DATA_DIR`), such as a cloned volume or image that carries the `node-identity` file. A process of this node that crashed holds its claim until its lease runs out (9 seconds). The claim is also held by every lease renewal: a running process that stalled past its lease while another incarnation claimed its identity finds this at its next renewal and stops as fenced with this code.",
        "Give every node its own data directory: on a cloned volume, delete the copied `node-identity` file so this node mints its own identity. If the previous process of this node has just crashed, restart after its lease runs out. This is a deliberate boot refusal, not a crash.";

    /// The operator's `node.id` is outside its grammar, takes a prefix reserved for generated ids, or
    /// is `admin`.
    NODE_ID_INVALID = 1058, Durability, Fatal, "node-id-invalid", "1.6.0", false,
        "node.id is not a node id (configuration refused)",
        "`node.id` names this node's stable identity, the one it keeps across restarts; the audit chain is named by the stable identity, so a restart continues it. It takes 1 to 63 characters of lowercase letters, digits and `-`, and starts and ends with a letter or a digit. The prefixes `node_` and `nid_` are reserved for the identities the engine generates (a boot's incarnation, a minted stable identity), so an operator id never reads as one, and `admin`, the closed audit chain a 1.5.5 store carried, is refused too. The configuration is refused at `--validate`, at startup and by the admin document edit; the message quotes the value and says which rule it breaks.",
        "Write node.id within the grammar, for example `node: { id: edge-1 }`, or remove it to keep the identity the node's data directory holds.";

    /// `node.id` names a different identity than the one the node's data directory keeps.
    NODE_ID_MISMATCH = 1059, Durability, Fatal, "node-id-mismatch", "1.6.0", false,
        "node.id differs from the identity the data directory keeps (boot refuses to start)",
        "The node keeps its stable identity in the file `node-identity` in its data directory (`BUSBAR_DATA_DIR`): minted at its first boot, or the configured `node.id` when one was set then. This boot's `node.id` names a different identity than the kept one, either because the data directory belongs to another node or because `node.id` was changed between boots. Running under the configured id would start a second audit chain for this node, and rewriting the kept identity would hide where the first one ended, so the boot REFUSES to start. The configuration never wins over the kept identity and the file is left as found. The message names both identities.",
        "Remove node.id, or set it to the kept identity the message names, to boot as this node. If this data directory belongs to another node, point BUSBAR_DATA_DIR at the data directory of the node node.id names. To give the node a new identity on purpose, start it on a new data directory: its earlier audit chain then ends where it ended. This is a deliberate boot refusal, not a crash.";

    /// Readiness reason: a configured plane's door did not open.
    READINESS_PLANE_NOT_OPEN = 7112, Plane, Actionable, "readiness-plane-not-open", "1.6.0", false,
        "Not ready: a configured plane is not open",
        "A plane configured in this generation has a door slot whose facing did not answer, so it serves nothing. /readyz answers 503 and GET /info readiness names this reason with the time the plane's door was first refused (since_ms), kept across reloads while it stays refused.",
        "Read the plane's own diagnostic for why its door did not open, fix it and reload.";

    /// Readiness reason: every lane of every seat is suppressed by its breaker.
    READINESS_NO_USABLE_LANES = 5053, Proxy, Actionable, "readiness-no-usable-lanes", "1.6.0", false,
        "Not ready: no usable lanes",
        "Every member of every seat this generation published is suppressed by its breaker (an upstream outage the probes or traffic recorded). /healthz answers 503 \"no usable lanes\", /readyz answers 503 and GET /info readiness names this reason with the time the last usable lane went down (since_ms).",
        "Check the upstreams' availability; readiness returns once a half-open probe succeeds on any lane.";

    /// RETIRED before 1.6.0 shipped: nothing emits it. The number is kept so a log line from a pre-release build still resolves to an entry that says what happened.
    UNIT_FLUSH_BATCH_REDUCED = 8031, Governance, Actionable, "unit-flush-batch-reduced", "1.6.0", true,
        "A unit checkpoint flush batch was refused whole; smaller batches were used — RETIRED",
        "RETIRED. Nothing emits this code: the unit checkpoint and recovery custody pipeline was removed before 1.6.0 shipped; a finished unit's money rides the cold-path batch beside its audit line, which splits a large tick into consecutive appends by the store's declared bound.",
        "Nothing emits this code. See BUSBAR-2060.";

    /// A fleet cap bucket refuses admissions until the window ends: its stored record is pre-release, or its unit
    /// list is invalid (a unit named twice or an impossible unit name).
    FLEET_CAP_BUCKET_REFUSED = 8032, Governance, Actionable, "fleet-cap-bucket-refused", "1.6.0", false,
        "A fleet cap bucket is refused for this window (pre-release record or invalid unit list)",
        "Admissions on this fleet cap bucket are REFUSED until the window ends; the cap is never skipped. Either its stored record was written by a pre-release 1.6.0 build and this release cannot read it (the same pre-release store BUSBAR-9029 describes), or the cap's unit list is invalid: it names a unit twice or names an impossible unit name (Error::UnitList). The refusal is reported once per bucket and window; no spend is dropped and none is charged twice.",
        "For a pre-release record, follow the remedy of BUSBAR-9029: start this release on a fresh store, or start the pre-release build that wrote the store, let it settle its units and stop it gracefully, then start this release. For an invalid unit list, correct the fleet cap's unit list in the configuration (list each unit once, using real unit names) and reload; admissions on the bucket resume when the window ends or the cap is corrected.";

    /// RETIRED before 1.6.0 shipped: nothing emits it (a code travels with its emitter). The number is
    /// kept so a log line from a development build still resolves; the emitter's branch allocates its own.
    LEDGER_TOTAL_BELOW_ZERO = 8033, Governance, Actionable, "ledger-total-below-zero", "1.6.0", true,
        "A ledger total read below zero — RETIRED",
        "RETIRED. Nothing emits this code: 1.6.0 never reads a ledger total below zero. A node's per-node ledger row is never written below zero, and a stored row below zero is refused as a corrupt per-node ledger row, so no sum of them reads below zero.",
        "Nothing emits this code.";

    /// A money step at a unit's end answered an error; its money was not carried and the step is retried.
    MONEY_RESULT_REFUSED = 8034, Governance, Actionable, "money-result-refused", "1.6.0", false,
        "A money step at a unit's end was refused and its money was not carried",
        "A money step at the end of a governed unit (a native ordinary terminal transfer, a startup-cancel refund or a boot flush) answered an error. Its money was NOT carried: nothing was charged or refunded by that step, the unit stays installed and the step is retried. Every refusal is counted in busbar_money_results_refused_total{site}, labelled by the site that made the step, and the log line names the site and the unit.",
        "The log line names the site and the unit. A single refusal is retried and needs no action. A sustained rate of busbar_money_results_refused_total means the store or the ledger refuses the write: see the store's own diagnostics.";

    /// A run's stated usage, binding or close was refused (Unbound, Rebound, Restated, a late final, Unstatable, Corrupt, Unwritable).
    RUN_RECEIPT_REFUSED = 8035, Governance, Actionable, "run-receipt-refused", "1.6.0", false,
        "A run's stated usage was refused and nothing was billed by it",
        "A run's stated usage, binding or close was refused and nothing was billed by it. The cause is one of: no billing binding for the run id (Unbound: the run was not opened through this gateway, or its binding is gone); a second binding naming another payer (Rebound); a different final for a run that already has a receipt (Restated: the digest of run id, class and count differs); a final that arrived after the run was closed unread at its ceiling and the 10-minute margin (a late final); a final its binding cannot bill (Unstatable: another payer, a payer bucket with no window, or no pricing version); a stored run row that does not decode (Corrupt); or a run row the money candidate refused alone (Unwritable). Each refusal is counted, and the log line names the run instance and reference and the cause.",
        "The log line names the run (instance and reference) and the cause. A single Unbound, Rebound or Restated refusal needs no action; a repeated one means the plane reports a run it did not open, or states two different finals for one run: fix the plane. Unstatable or Corrupt means the payer or the stored row needs inspection. Unwritable and a late final are bills not written for a run already served: the line carries the cells, the deltas and the pricing version; enter them as a usage correction. Run receipts a terminal money writer still holds at shutdown are reported as BUSBAR-8036, not here.";

    /// One unit's money tail was refused alone by the money writer, or held by a writer that ended for good; its money is not billed.
    MONEY_TAIL_REFUSED = 8036, Governance, Actionable, "money-tail-refused", "1.6.0", false,
        "One unit's money tail was refused and its money was not billed",
        "The money writer did not bill one unit's money tail, for one of two reasons. It refused the tail on its own: alone its encoding is larger than the commit bound the store declares (the only proof of size: a busy store or a plain refusal never refuses a tail), its counts or the node's total with it leave the exact range, or it carries selected money (never written); every other tail of the batch commits, and the refusal is counted in the money writer's refused tails. Or the writer ended for good (fenced, or refused and paged) while it held the tail: it never writes again and a restart takes a new node id, so no process bills that tail; each tail it held, and the money of each run receipt it held (its owner is never told), is logged once and kept until the process ends. A refused run receipt is reported under its own code. The unit was already served: its money is NOT billed. The log line names the node, the unit, the reason, every cell with its signed delta, and every metering row with its key, day, lane, provider, group, pricing version and counts.",
        "Correct the bill from the log line: apply its cells and deltas to the named buckets, and its metering rows under their pricing version. A single refusal needs nothing more. A refused Running tail (a held session's running report) may already be PARTLY covered by a below-zero repair: the session's end bills a SIGNED remainder against every report it published, the refused one included, so without the refused money a later negative remainder can read that segment below zero, and its once-only below-zero repair (BUSBAR-8037) writes part of the refused money back as a permanent correction row. For example, a running report of +5 is refused alone, the session's end of -12 commits, and the repair writes +2: correct only the remaining +3, not +5. Before correcting such a line, subtract every below-zero repair BUSBAR-8037 reported for the same bucket, window and segment, so the money is never corrected twice. Only a repeated TooLarge refusal means one unit's money exceeds the store's commit bound: raise the store's request limit. An Overflow refusal (a count or total out of the exact range) or a Selected refusal (selected money, never written) is not about size: raise no limit, and report it with the line. For a line logged at a terminal end, act first on the writer's own paged reason; if the line says in_doubt=true, or its reason names reconciliation or a watermark that is not the node's own, the batch may have applied: compare the node's rows before correcting, and never bill it twice.";

    /// A ledger segment total read below zero: read as zero there; a usage segment is repaired once, a metering total is counted.
    LEDGER_TOTAL_READ_BELOW_ZERO = 8037, Governance, Actionable, "ledger-total-read-below-zero", "1.6.0", false,
        "A ledger segment total read below zero and was read as zero",
        "One segment of a ledger total (a bucket window's requests, its fee base in one era, or one unit on one lane in one era; or one counter of a metering row) was read below zero: the frozen base plus every node's signed rows plus the corrections summed below zero. That segment reads as zero; every other segment and every whole counter (the sum of its segments) reads as stored. A usage segment is repaired ONCE by a signed correction row (reason \"below-zero repair\") written on the cold tick by the node whose repair lands, and reported once then. A metering total has no correction rows: it reads as zero for that counter, and every read of it is counted and reported with the day, the metering identity and the deficit.",
        "For a usage segment, nothing to do: the repair is already made; the log line names the bucket, the window, the segment and the deficit. For a metering total, the invoice row of that identity and day reads zero for the counter named: keep the store and the log lines as evidence and report it, since a signed remainder is written under its session's day and this is not expected.";

    /// A config removes or replaces auth.signing_key without a rotation while state is sealed under it; refused.
    SIGNING_KEY_IN_USE = 8040, Governance, Actionable, "signing-key-in-use", "1.6.0", false,
        "auth.signing_key cannot be removed or replaced while state is sealed under it (refused)",
        "A configuration (a reload, an admin apply, or a boot) removes auth.signing_key, or replaces it without naming the old key as previous, while the store records that the key in use was installed for sealing (from then on recoverable credentials and the other rows core seals may rest under the at-rest key derived from it). Applying it could leave that state unopenable, so it is refused: on a reload or an admin apply the running configuration and its keys are unchanged, and at boot the node refuses to start rather than serving requests that would each fail. The decision is made once, from one marker row the store keeps, never by reading the sealed rows. The refusal is audited as config.signing_key_refused. Audit cursors alone never cause it.",
        "Rotate instead of removing or replacing: set the new key as auth.signing_key and list the old key first in auth.signing_keys_verify_only, apply it, wait until a node logs 'auth.signing_key rotation complete' (the sealed state is re-sealed under the new key), then remove the old key from auth.signing_keys_verify_only. A store whose state was sealed under a key keeps needing a signing key: it cannot go back to running with none. A lost key has no bypass: state sealed under a lost key cannot be recovered. The node boots again only with that key restored (as auth.signing_key, or first in auth.signing_keys_verify_only to rotate away from it), or over a store that holds no sealed state, which in 1.6.0 means a new, empty store: everything the old store kept starts over. There is no supported way to remove only the sealed rows from a store.";

    /// A writer that never retired was closed, but its shutdown.drain_incomplete record could not be queued.
    SHUTDOWN_DRAIN_INCOMPLETE_UNRECORDED = 9021, Boot, Actionable, "shutdown-drain-incomplete-unrecorded", "1.6.0", false,
        "A closed writer's shutdown.drain_incomplete record could not be queued (retried)",
        "This process closed the store writer of a previous process that never retired (a successor on the same host, a recovery adopter, or the start-up expired-lease pass), but the admin audit queue refused its shutdown.drain_incomplete record: the queue was full or no entropy was available. The record is kept, named here with the writer's epoch, id, node and host, retried every second until it is queued and confirmed, and printed at exit if it is still refused. No later process records this writer.",
        "Check the admin audit store's health: the queue is full because its appends do not complete. The record is retried on its own; if this process exits first, its stderr carries the writer's identity as the only evidence.";

    /// A writer lease or host assignment row did not decode; the expired-writer pass never closes it.
    EXPIRED_WRITER_ROW_INVALID = 9022, Boot, Actionable, "expired-writer-row-invalid", "1.6.0", false,
        "A writer lease or host assignment row does not decode (never closed)",
        "The start-up pass that closes writers whose lease expired at least one lease TTL ago found a writer lease or host assignment row it cannot decode. It never closes or deletes such a row; it reports it once per start with the row's key.",
        "Inspect the named key in the store's node schema. A row written by another program or a damaged store needs operator repair; busbar leaves it in place.";

    /// The expired-writer pass could not close a writer, or delete a closed writer's lease row.
    EXPIRED_WRITER_CLOSE_FAILED = 9023, Boot, Actionable, "expired-writer-close-failed", "1.6.0", false,
        "An expired writer was not closed (the next start retries)",
        "The start-up pass that closes writers whose lease expired at least one lease TTL ago could not close the named writer, could not delete a closed writer's lease row, or could not scan the node schema, usually because the store did not answer. The writer stays open and the next start of any gateway on this store retries.",
        "Check the store's health. Nothing is lost: the writer is closed, and its shutdown.drain_incomplete record written, by a later start.";

    /// More expired writers remain than one start closes.
    EXPIRED_WRITERS_REMAINING = 9024, Boot, Actionable, "expired-writers-remaining", "1.6.0", false,
        "More expired writers remain than one start closes (the next start continues)",
        "The start-up pass closes at most 256 expired writers per start, so its cost stays bounded. More remained; the next start of any gateway on this store continues with them.",
        "None if starts continue. Many expired writers point at many processes that did not retire: check why shutdowns are not completing.";

    /// A waiting process sees another owner converting this dataset's record format and waits for it.
    FORMAT_MIGRATION_WAITING = 9025, Boot, Actionable, "format-migration-waiting", "1.6.0", false,
        "Waiting on another owner's record-format conversion of this dataset (no listener bound yet)",
        "This dataset's records are being converted to a newer format by another process (the migration owner the manifest names), and the conversion's rows (dataset root, manifest, step cursor, owner's writer row) changed within the stall window, so this process waits; this build has no record-format step and never claims it. It binds no listener while it waits. The line names the owner's writer id, how long ago the conversion last changed and when this process stops waiting if nothing changes. A restart resets the wait.",
        "Let it wait: once the owner publishes the newer format, stops making progress for the window, or the whole wait reaches 180 s (twice the window) while its rows keep changing, this build refuses it (NEWER: run that version) before any write; it never claims or resumes the conversion. A record-format upgrade needs the whole fleet stopped (docs/migration-1.6.md, Shared datasets with a changing core record format): stop any process of the old release that still reaches this store.";

    /// RETIRED: nothing emits it; the restore quarantine (the `--restore-quarantine` flag) was removed. The number is kept so a log line from a pre-release build still resolves.
    STORE_RESTORED = 9026, Boot, Actionable, "store-restored", "1.6.0", true,
        "This node is in restore quarantine: the Store was restored and is not yet declared — RETIRED",
        "RETIRED. Nothing emits this code: the restore quarantine and its --restore-quarantine flag were removed.",
        "Nothing emits this code.";

    /// A retired 1.5.x launch environment variable is set; 1.6 converts it, as the line says.
    RETIRED_ENV_VAR_IGNORED = 3029, Config, Actionable, "retired-env-var-ignored", "1.6.0", false,
        "A retired launch environment variable is set (converted or ignored)",
        "busbar 1.6 retired the launch variables BUSBAR_PROVIDERS, BUSBAR_WORKER_THREADS, TOKIO_WORKER_THREADS, BUSBAR_UPSTREAM_HTTP1_ONLY and BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE. None refuses a start: each one set is said once, never echoing its value. BUSBAR_PROVIDERS is read as the providers catalog path, as 1.5.5 read it, unless --providers names one; the two upstream variables are applied over their configuration keys, as 1.5.5 applied them; the two worker variables choose the data-plane worker count around `advanced.worker_threads`, as 1.5.5 ordered them (BUSBAR_WORKER_THREADS wins over the key, TOKIO_WORKER_THREADS stands in for an unset key), and one that is not a positive integer is not read. Emitted pre-tracing, to stderr, at boot and by --validate.",
        "Move the value into config.yaml where a key exists (`providers_file:`, the upstream keys, `advanced.worker_threads`), validate, then remove the variable from the launcher.";
}

/// The page text (template + example) of every templated code the host knows: the catalog's own
/// [`TEXTS`] and the contract-owned codes the catalog re-exports.
pub fn all_texts() -> Vec<busbar_contract::diagnostic::ErrorText> {
    TEXTS
        .iter()
        .chain(busbar_contract::diagnostic::CONTRACT_TEXTS)
        .copied()
        .collect()
}

pub fn render_markdown_for(catalog: &[&Diagnostic]) -> String {
    let mut out = String::new();
    out.push_str("# Busbar diagnostics catalog\n\n");
    out.push_str(
        "Every operator-facing log line from busbar carries a stable `BUSBAR-NNNN` code in its \
         `diag` field. Find the code below for what it means, whether it needs action, and what \
         to do. This page is generated from the code — do not edit by hand.\n\n",
    );
    out.push_str(
        "A plugin that declares its own error numbers writes them as `BUSBAR-<plugin>-NNNN` \
         (for example `BUSBAR-acme-0042`), with the plugin's own name and never in the `diag` \
         field. Those codes belong to the plugin, not to this catalog; core does not vouch for \
         their text.\n\n",
    );
    out.push_str("Codes are grouped by class (the thousands digit).\n\n");
    for class in Class::ALL {
        let mut rows: Vec<&Diagnostic> = catalog
            .iter()
            .copied()
            .filter(|d| d.class == class)
            .collect();
        if rows.is_empty() {
            continue;
        }
        rows.sort_by_key(|d| d.code);
        out.push_str(&format!(
            "## {}xxx — {}\n\n",
            class.ordinal(),
            class.title()
        ));
        for d in rows {
            let retired = if d.retired { " *(retired)*" } else { "" };
            out.push_str(&format!(
                "<a id=\"{slug}\"></a>\n### {banner} — {title}{retired}\n\n\
                 - **Severity:** {sev}\n- **Since:** {since}\n- **Slug:** `{slug}`\n\n\
                 {summary}\n\n**What to do:** {action}\n\n",
                slug = d.slug,
                banner = d.banner(),
                title = d.title,
                retired = retired,
                sev = d.severity.as_str(),
                since = d.since,
                summary = d.summary,
                action = d.action,
            ));
        }
    }
    out
}

#[cfg(any(test, feature = "test-support"))]
pub fn render_json_for(catalog: &[&Diagnostic]) -> String {
    let mut items = Vec::new();
    let mut sorted = catalog.to_vec();
    sorted.sort_by_key(|d| d.code);
    for d in sorted {
        items.push(format!(
            "  {{\n    \"code\": \"{banner}\",\n    \"number\": {num},\n    \"class\": \"{class}\",\n    \
             \"slug\": \"{slug}\",\n    \"title\": {title},\n    \"severity\": \"{sev}\",\n    \
             \"summary\": {summary},\n    \"action\": {action},\n    \"since\": \"{since}\",\n    \
             \"retired\": {retired}\n  }}",
            banner = d.banner(),
            num = d.code,
            class = class_key(d.class),
            slug = d.slug,
            title = json_str(d.title),
            sev = d.severity.as_str(),
            summary = json_str(d.summary),
            action = json_str(d.action),
            since = d.since,
            retired = d.retired,
        ));
    }
    format!("[\n{}\n]\n", items.join(",\n"))
}

#[cfg(any(test, feature = "test-support"))]
fn class_key(c: Class) -> &'static str {
    match c {
        Class::Durability => "durability",
        Class::Audit => "audit",
        Class::Config => "config",
        Class::Auth => "auth",
        Class::Proxy => "proxy",
        Class::Plugins => "plugins",
        Class::Plane => "plane",
        Class::Governance => "governance",
        Class::Boot => "boot",
    }
}

#[cfg(any(test, feature = "test-support"))]
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Where every code's docs page lives: `<base>BUSBAR-NNNN`.
pub const ERROR_DOCS_BASE: &str = "https://getbusbar.com/docs/1.6/errors/";

/// A message a user or operator reads under `diag`: `BUSBAR-NNNN: <detail>. See <docs page>`.
/// The same shape `Diagnostic::coded` renders on the operator-error-codes registry.
pub fn coded(diag: &Diagnostic, detail: impl std::fmt::Display) -> String {
    let banner = diag.banner();
    format!("{banner}: {detail}. See {ERROR_DOCS_BASE}{banner}")
}

/// THE ONE BOUNDING of words a far end can shape (a refused handshake's rustls words echo the names
/// its certificate presents) before a line, a record or `/stats` carries them: at most 256
/// characters, every control character (a newline, a carriage return, an escape) and every bidi or
/// other invisible format character or line break (U+061C, U+200B to U+200F, U+2028 and U+2029 the line
/// and paragraph separators, U+202A to U+202E, U+2060 to U+2069, U+FEFF: a certificate name could
/// reorder, hide or break an operator's log line) written escaped
/// (`\n`, `\u{1b}`, `\u{202e}`), never raw. An escape that would cross the bound is left out whole. Used by the
/// connector's BUSBAR-5047 line and the kernel's `upstream_untrusted` line and `/stats` reason alike.
#[cold]
#[must_use]
pub fn bounded_words(words: &str) -> String {
    const MOST: usize = 256;
    let mut out = String::with_capacity(words.len().min(MOST));
    let mut count = 0;
    for c in words.chars() {
        if c.is_control() || format_char(c) {
            let escaped: String = c.escape_default().collect();
            let n = escaped.chars().count();
            if count + n > MOST {
                break;
            }
            out.push_str(&escaped);
            count += n;
        } else {
            if count >= MOST {
                break;
            }
            out.push(c);
            count += 1;
        }
    }
    out
}

/// A bidi control, an invisible format character or a Unicode line or paragraph separator ([`bounded_words`] writes it escaped).
const fn format_char(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2069}'
            | '\u{feff}'
    )
}

/// `warn!` carrying the `diag = "BUSBAR-NNNN"` field. First arg is the [`Diagnostic`] const.
#[macro_export]
macro_rules! diag_warn {
    ($diag:expr, $($rest:tt)*) => {
        ::tracing::warn!(diag = %$diag.banner(), $($rest)*)
    };
}
/// `error!` carrying the `diag = "BUSBAR-NNNN"` field.
#[macro_export]
macro_rules! diag_error {
    ($diag:expr, $($rest:tt)*) => {
        ::tracing::error!(diag = %$diag.banner(), $($rest)*)
    };
}
/// `debug!` carrying the `diag = "BUSBAR-NNNN"` field (the benign-recurring / latched-quiet arm).
#[macro_export]
macro_rules! diag_debug {
    ($diag:expr, $($rest:tt)*) => {
        ::tracing::debug!(diag = %$diag.banner(), $($rest)*)
    };
}
pub use crate::{diag_debug, diag_error, diag_warn};

/// The reserved observer path is visible to the normal stderr layer but excluded from every
/// export projection, including events attached to an otherwise exportable parent span.
pub const EXPORT_LOSS_TARGET: &str = "busbar::export::loss";

/// Bounded caller-selected first/retry notification. Deliberately bypasses `emit` and its
/// actionable diagnostic audit event: the observer already owns its one native original.
pub fn export_loss(first: bool, instance: &str) {
    let diagnostic = if first {
        EXPORT_LOSS_OBSERVED
    } else {
        EXPORT_LOSS_UNCONFIRMED
    };
    tracing::warn!(target: EXPORT_LOSS_TARGET, diag = %diagnostic.banner(), instance, "export observation requires attention");
}

/// One disk-lane fault of an export instance, logged once per condition by its latch
/// (`export::disk_faults`). `code` is the instance plugin's declared code for `number`; without
/// one the line is still written, carrying only the `fault` word. `lost`: an open or append
/// failure (lines of this export are being dropped) logs at error; a rotation fault loses nothing
/// and logs at warn. Written under [`EXPORT_LOSS_TARGET`], so it never feeds an exporter.
pub fn export_disk_fault(
    code: Option<crate::plugin_text::PluginCode>,
    fault: &'static str,
    number: u16,
    lost: bool,
    instance: &str,
    path: &str,
    os: &str,
) {
    match (code, lost) {
        (Some(code), true) => {
            tracing::error!(target: EXPORT_LOSS_TARGET, diag = %code, instance, path, fault, number, error = os, "export file cannot be written; lines of this export are being dropped")
        }
        (None, true) => {
            tracing::error!(target: EXPORT_LOSS_TARGET, instance, path, fault, number, error = os, "export file cannot be written; lines of this export are being dropped")
        }
        (Some(code), false) => {
            tracing::warn!(target: EXPORT_LOSS_TARGET, diag = %code, instance, path, fault, number, error = os, "export file rotation failed; no lines were lost")
        }
        (None, false) => {
            tracing::warn!(target: EXPORT_LOSS_TARGET, instance, path, fault, number, error = os, "export file rotation failed; no lines were lost")
        }
    }
}
