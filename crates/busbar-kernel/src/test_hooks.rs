// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub mod tokens {
    use busbar_contract::caps::{
        Capability, DurabilityLost, Exit, Grant, KernelSeal, Origin, OriginKind, Outcome, Pass,
        Posted, Step, UnitEnd,
    };

    pub fn seal() -> KernelSeal {
        crate::seal::acquire()
    }

    pub fn pass<S: Step>() -> Pass<S> {
        Pass::mint(&seal())
    }

    pub fn grant<C: Capability>() -> Grant<C> {
        Grant::mint(&seal())
    }

    pub fn origin(kind: OriginKind) -> Origin {
        Origin::seal(&seal(), kind)
    }

    pub fn end(outcome: Outcome, posted: Result<Posted, DurabilityLost>) -> UnitEnd {
        UnitEnd::seal(&grant::<Exit>(), outcome, posted)
    }
}

/// The operator credential for a kernel test with no admitted auth rows (TST-7): the first-party
/// claim a linked `admin-tokens` row states, bound through the production process-start binding
/// ([`crate::preflight::install_operator`]). Nothing is bypassed: the config a test reads then
/// takes the closed default admin chain `[<operator>, keys]`, and the operator's settings are the
/// 1.6 `{sha256: ..}` object ([`SETTINGS_SHA256`]). The binding is process-global and the first one
/// stands (nextest runs each test in its own process).
pub mod operator {
    use busbar_contract::auth_calls::OperatorClaim;

    use crate::preflight::{install_operator, Judged, OperatorBinding};

    /// The operator row's config key, as the linked first-party row states it.
    pub const PROVIDER: &str = "admin-tokens";

    /// The operator token a test presents, as `Authorization: Bearer`.
    pub const TOKEN: &str = "test";

    /// The operator's settings: the SHA-256 of [`TOKEN`] as 64 lower-case hex characters.
    pub const SETTINGS_SHA256: &str =
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    /// Bind [`PROVIDER`] as this process's first-party operator credential and return the
    /// operator key configuration now names it by.
    pub fn bind() -> &'static str {
        install_operator(OperatorBinding::Bound(Judged {
            words: Ok(Some(OperatorClaim {
                provider: PROVIDER.to_owned(),
                canonical: "busbar-auth-admin-tokens".to_owned(),
                principal: "admin".to_owned(),
                first_party: true,
                version: env!("CARGO_PKG_VERSION").to_owned(),
                signer: "busbar".to_owned(),
            })),
            inert: Vec::new(),
        }));
        crate::config::operator_provider()
    }
}

/// The boot's merge of installed and built-in plane declarations, for a dependent's registry
/// tests (dist registry_cross_plane): kept crate-private outside the test hooks (BP14).
pub fn merged_boot_plane_decls(
    installed: &[&'static crate::plane_driver::registry::PlaneDecl],
    builtins: &[&'static crate::plane_driver::registry::PlaneDecl],
) -> Vec<&'static crate::plane_driver::registry::PlaneDecl> {
    crate::off_path::plane_registry::merged_boot_plane_decls(installed, &[], builtins)
}

/// THE FALLBACK PLANE'S METRIC WORDS (D298): exactly the `D_METRIC_LABEL` words the fallback plane
/// states on core's series. Core spells none, so every test whose fallback plane names a member set,
/// a member or the producer drive states them here, in one place, and its expected exposition stays
/// the release's byte for byte.
pub mod metric_words {
    use busbar_contract::plane::metric_labels::{MEMBER_LABEL, MEMBER_SET_LABEL, PRODUCER_DRIVE};

    /// The `(slot, word)` pairs a test fallback plane declares (`PlaneDeclaration::metric_labels`).
    pub const FALLBACK: &[(&str, &str)] = &[
        (MEMBER_SET_LABEL, "pool"),
        (MEMBER_LABEL, "model"),
        (PRODUCER_DRIVE, "LlmProducerDrive"),
    ];

    /// The word [`FALLBACK`] states for `slot`.
    ///
    /// # Panics
    /// When [`FALLBACK`] states no word for `slot`: a test asking for one names a slot it declares.
    #[must_use]
    pub fn stated(slot: &str) -> &'static str {
        FALLBACK
            .iter()
            .find(|(stated, _)| *stated == slot)
            .map(|(_, word)| *word)
            .expect("the test fallback plane states a word for every slot a test reads")
    }
}

/// A fallback plane that states [`metric_words::FALLBACK`] and nothing else (D298), for a test that
/// reads core's series with no plane of its own bound.
static METRIC_WORDS_PLANE: crate::plane_driver::registry::PlaneDecl =
    metric_words_decl("metric-words");

/// [`METRIC_WORDS_PLANE`]'s row under the registry key `key`: a word a plane states is read under
/// that plane's own key, so a test that names its unit's plane binds the row under that name.
const fn metric_words_decl(key: &'static str) -> crate::plane_driver::registry::PlaneDecl {
    crate::plane_driver::registry::PlaneDecl {
        declaration: crate::plane_driver::registry::PlaneDeclaration {
            key,
            fallback: true,
            config_section: key,
            scope_kinds: &[],
            subject_noun: "member",
            admin_noun: "member",
            audit_kind: "member",
            signing_domain: None,
            signing_kid_prefix: None,
            owned_config_sections: &[],
            price_optional: &[],
            billable_classes: &[],
            class_parents: &[],
            fee_units: &[],
            metric_families: &[],
            record_kinds: &[],
            required_config_sections: &[],
            trust_keys: &[],
            served_op_classes: &[],
            record_attributes: &[],
            caller_credential_refusal: None,
            metric_labels: metric_words::FALLBACK,
            member_paths: &[],
            member_set_paths: &[],
            words: busbar_contract::member_set::MemberSetWords::CORE,
            want_keys: &[],
        },
        wire_format_names: |_| &[],
        provider_protocols: |_| &[],
        claims: |_| Vec::new(),
        admission: |_| None,
        build: |_, _| None,
        routes: None,
        openapi: None,
        hydrate: None,
        start: None,
        config_validate: None,
        named_def_list: None,
        named_def_get: None,
        registry_contains: None,
        openapi_schemas: None,
        on_swap: None,
        parse_section: None,
        parse_endpoint: None,
        lower_endpoint: None,
        build_runtime: None,
        viewer: None,
        retain_verify_gates: None,
        default_section: None,
        door: None,
    }
}

/// Bind `METRIC_WORDS_PLANE` as the process's only registered plane.
pub fn bind_metric_words_plane() {
    crate::plane_driver::registry::publish_planes(&[&METRIC_WORDS_PLANE]);
}

/// Bind the `METRIC_WORDS_PLANE` row under the key `plane` as the process's only registered plane.
/// A series' member set label is the word of the plane its `plane` label names, so a test whose
/// series name a plane binds the row under that name. Each key's row is made once and reused, so a
/// test that binds once per registered series does not leak one row per call.
pub fn bind_metric_words_plane_as(plane: &'static str) {
    use crate::plane_driver::registry::PlaneDecl;
    static ROWS: std::sync::Mutex<Vec<&'static PlaneDecl>> = std::sync::Mutex::new(Vec::new());
    let row = {
        let mut rows = ROWS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match rows.iter().find(|row| row.key == plane) {
            Some(row) => *row,
            None => {
                let row: &'static PlaneDecl = Box::leak(Box::new(metric_words_decl(plane)));
                rows.push(row);
                row
            }
        }
    };
    crate::plane_driver::registry::publish_planes(&[row]);
}

/// A DESCRIBED PLANE WITH MEMBER SETS, for a test that reads a word core takes from a plane's
/// declaration (its root term, its member-set and member nouns, its scope kinds, where its member
/// sets sit) with no plane image admitted. Core spells none of those words, so a test with no plane
/// bound reads core's own ([`busbar_contract::member_set::MemberSetWords::CORE`]); a test that
/// pins a released string binds a plane stating it here, and spells the word in the test itself.
///
/// The plane list is process-global ([`crate::plane_driver::registry::publish_planes`] replaces it
/// whole). CI runs every test in its own process (nextest), as
/// [`crate::test_hooks::bind_metric_words_plane`] relies on; a test that must also hold under one
/// shared `cargo test` process runs its body in a child of its own (as `busbar-core-admin`'s
/// `hook_attachment_tests` and `service_tests` do).
pub mod member_sets {
    use busbar_contract::member_set::MemberSetWords;

    use crate::plane_driver::registry::{PlaneDecl, PlaneDeclaration};

    /// What a test plane states about its member sets; every other fact is inert.
    #[derive(Clone, Copy, Debug)]
    pub struct Described {
        /// The registry key (the plane instance).
        pub key: &'static str,
        /// Whether it is the fallback plane (the one an unqualified 1.5.5 lane belongs to).
        pub fallback: bool,
        /// Its root term: the config key its block is read under.
        pub root_term: &'static str,
        /// The words an operator reads for its member sets and members.
        pub words: MemberSetWords,
        /// The scope kinds a grant or a limit names its member sets under.
        pub scope_kinds: &'static [&'static str],
        /// Where its members sit in its block.
        pub member_paths: &'static [&'static str],
        /// Where its member sets sit in its block.
        pub member_set_paths: &'static [&'static str],
    }

    /// The registry row a [`Described`] plane is published as (leaked for the process).
    #[must_use]
    pub fn row(described: Described) -> &'static PlaneDecl {
        Box::leak(Box::new(PlaneDecl {
            declaration: PlaneDeclaration {
                key: described.key,
                fallback: described.fallback,
                config_section: described.root_term,
                scope_kinds: described.scope_kinds,
                subject_noun: "member",
                admin_noun: "member",
                audit_kind: "member",
                signing_domain: None,
                signing_kid_prefix: None,
                owned_config_sections: &[],
                price_optional: &[],
                billable_classes: &[],
                class_parents: &[],
                fee_units: &[],
                metric_families: &[],
                record_kinds: &[],
                required_config_sections: &[],
                trust_keys: &[],
                served_op_classes: &[],
                record_attributes: &[],
                caller_credential_refusal: None,
                metric_labels: &[],
                member_paths: described.member_paths,
                member_set_paths: described.member_set_paths,
                words: described.words,
                want_keys: &[],
            },
            wire_format_names: |_| &[],
            provider_protocols: |_| &[],
            claims: |_| Vec::new(),
            admission: |_| None,
            build: |_, _| None,
            routes: None,
            openapi: None,
            hydrate: None,
            start: None,
            config_validate: None,
            named_def_list: None,
            named_def_get: None,
            registry_contains: None,
            openapi_schemas: None,
            on_swap: None,
            parse_section: None,
            parse_endpoint: None,
            lower_endpoint: None,
            build_runtime: None,
            viewer: None,
            retain_verify_gates: None,
            default_section: None,
            door: None,
        }))
    }

    /// Declare, with no plane row, that a loaded plane image's root term is `root_term` and that it
    /// checks grants under `kinds` (as a describe's `D_ROOT_TERM` and `D_CHECKED_KIND` do): its grant
    /// is then `allowed_<root_term>`, granting `kinds`, and each of them is a declared kind. Additive
    /// for the process, like the describes it stands for. A test that grants a plane's member sets
    /// with no plane bound states the plane's words here, spelled in the test itself.
    pub fn declare_grant(root_term: &str, kinds: &[&str]) {
        let checked: Vec<Box<str>> = kinds.iter().map(|kind| Box::<str>::from(*kind)).collect();
        crate::plane_driver::port_routes::declare_described_kinds(
            Some(root_term),
            &[],
            &[],
            &checked,
        );
    }

    /// Publish `planes`, in order, as the process's registered planes (replacing any list bound
    /// before). At most one of them may be the fallback plane.
    pub fn bind(planes: &[Described]) {
        debug_assert!(
            planes.iter().filter(|plane| plane.fallback).count() <= 1,
            "a test binds at most one fallback plane"
        );
        let rows: Vec<&'static PlaneDecl> = planes.iter().map(|plane| row(*plane)).collect();
        crate::plane_driver::registry::publish_planes(&rows);
    }
}
/// The plane name of the fixture plane's sum ([`install_fixture_plane_units`]): no test plane
/// declares it, so the sum is never confused with one a test installs for its own plane.
pub const FIXTURE_PLANE: &str = "unit-fixture-plane";

/// The sum a plane image of the fallback kind states, as a test needs it: `tokens` over the four
/// classes the existing tests ledger, declared by `plane` (`fallback`: it also owns the
/// unqualified lanes). A test whose lanes belong to another plane installs this for that plane.
pub fn fixture_unit_sum(plane: &str, fallback: bool) -> crate::governance::units::UnitSum {
    crate::governance::units::UnitSum {
        name: "tokens".into(),
        plane: plane.into(),
        fallback,
        classes: ["input", "output", "cache_read", "cache_write"]
            .map(Box::<str>::from)
            .into(),
    }
}

/// Install the fixture plane's sum ([`fixture_unit_sum`] for [`FIXTURE_PLANE`], owning the
/// unqualified lanes): what a test outside the kernel calls where it once relied on core deriving
/// that sum itself. Production installs sums only from the admitted images' declarations. Calling
/// it again changes nothing.
pub fn install_fixture_plane_units() {
    crate::governance::units::install_unit_sums(vec![fixture_unit_sum(FIXTURE_PLANE, true)])
        .expect("the fixture plane's sum installs");
}

/// The kernel's own tests: the fixture plane's sum is installed before any sum is read
/// (`governance::units::declared_sums`), so every kernel test sees it as the first declared sum.
/// It publishes directly: the first read happens inside `install_unit_sums` too, under its lock.
#[cfg(test)]
pub(crate) fn fixture_plane_units_once() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        crate::governance::units::publish(vec![fixture_unit_sum(FIXTURE_PLANE, true)].leak());
    });
}

/// DIAG-STALL (diagnostic, remove once pinned): phase marks on the configuration mutation path, so
/// a test on a one-worker runtime can say which phase held the worker when its liveness probe saw
/// its worst gap. A mark reads the monotonic clock and appends to a list, only while armed; it
/// never awaits or yields, so it does not move the phases it times.
#[cfg(any(test, feature = "test-support"))]
pub mod diag_stall {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, PoisonError};
    use std::time::Instant;

    static ARMED: AtomicBool = AtomicBool::new(false);
    static MARKS: Mutex<Vec<(Instant, &'static str)>> = Mutex::new(Vec::new());

    /// Start recording: clears what an earlier arming recorded.
    pub fn arm() {
        MARKS.lock().unwrap_or_else(PoisonError::into_inner).clear();
        ARMED.store(true, Ordering::SeqCst);
    }

    /// Stop recording and answer every mark since [`arm`], in the order recorded.
    pub fn disarm() -> Vec<(Instant, &'static str)> {
        ARMED.store(false, Ordering::SeqCst);
        std::mem::take(&mut *MARKS.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Record that `phase` starts now (nothing when not armed).
    pub fn mark(phase: &'static str) {
        if ARMED.load(Ordering::Relaxed) {
            let now = Instant::now();
            MARKS
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((now, phase));
        }
    }
}
