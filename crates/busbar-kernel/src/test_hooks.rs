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

/// THE FALLBACK PLANE'S METRIC WORDS (D298): exactly the `D_METRIC_LABEL` words busbar-plane-llm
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
