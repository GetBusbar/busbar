// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Validation against one frozen plane declaration (moved here from busbar-ports `codec::fallback_usage` with the
//! answer walk that judges under it; one codec). No routing, mutable accounting or settlement.

use crate::records::RecErr;

use super::out::UsageClass;
use crate::types::KindCode;
use crate::versions::{Additions, additions_of, revision_of};

/// The ADDED plane items an image built at this engine's own plane revision may state.
const ENGINE_ADDITIONS: Additions = additions_of(KindCode::Plane, revision_of(KindCode::Plane));

/// Borrowed from the same admitted instance generation; never reconstructed from output facts.
#[derive(Clone, Copy)]
pub struct Declaration<'a> {
    facts: u64,
    classes: &'a [UsageClass],
    /// D_PROJECT_KEY*: the only names a PROJECT_FIELD may state.
    project_keys: &'a [Box<str>],
    /// D_CONTENT_TYPE: the type of the plane's CONTENT; `None` = the plane states no CONTENT.
    content_type: Option<&'a str>,
    /// D_OUTPUT_CONTENT_TYPE: the type of the plane's OUTPUT; `None` = the plane states no OUTPUT.
    output_content_type: Option<&'a str>,
    /// D_WANT_KEY*: the only capacity names a W_NEEDS may state.
    want_keys: &'a [Box<str>],
    /// Who answers under this declaration, for the host's diagnostics only: the configured instance name
    /// and its count of projection-cap refusals (the rate limit of their WARN). `None`: nobody is named.
    who: Option<(&'a str, &'a core::sync::atomic::AtomicU64)>,
    /// The ADDED plane items the answering image may state (INTERFACE-MOVE row 24 C, `Admitted::additions`):
    /// assembled once at admission from the revision its stamp states. Default: this engine's own revision.
    additions: Additions,
}

impl<'a> Declaration<'a> {
    pub const fn legacy() -> Self {
        Self {
            facts: 0,
            classes: &[],
            project_keys: &[],
            content_type: None,
            output_content_type: None,
            want_keys: &[],
            who: None,
            additions: ENGINE_ADDITIONS,
        }
    }

    /// The declaration of an image whose usage facts are `facts` and whose declared classes are `classes`. REVIEW M9:
    /// the retired attempt facts are refused at describe (`describe.attempt_usage`, `describe.prepared_estimates`),
    /// so nothing is left to judge here; the `Result` is kept for the callers that treat a declaration as checked.
    pub fn new(facts: u64, classes: &'a [UsageClass]) -> Result<Self, RecErr> {
        Ok(Self {
            facts,
            classes,
            project_keys: &[],
            content_type: None,
            output_content_type: None,
            want_keys: &[],
            who: None,
            additions: ENGINE_ADDITIONS,
        })
    }

    /// The same declaration with the plane's hook projection items (1.6 growth): the PROJECT_FIELD names it
    /// declared (D_PROJECT_KEY*) and its CONTENT type (D_CONTENT_TYPE).
    #[must_use]
    pub const fn with_projection(
        self,
        project_keys: &'a [Box<str>],
        content_type: Option<&'a str>,
    ) -> Self {
        Self {
            project_keys,
            content_type,
            ..self
        }
    }

    /// The same declaration naming who answers under it (the configured instance name) and the count its
    /// projection-cap refusals are rate-limited by: diagnostics only, never a decision.
    #[must_use]
    pub const fn with_who(
        self,
        name: &'a str,
        refusals: &'a core::sync::atomic::AtomicU64,
    ) -> Self {
        Self {
            who: Some((name, refusals)),
            ..self
        }
    }

    /// Who answers under this declaration ([`Self::with_who`]); `None`: nobody is named.
    pub const fn who(self) -> Option<(&'a str, &'a core::sync::atomic::AtomicU64)> {
        self.who
    }

    /// The same declaration with the capacity names the plane declared (D_WANT_KEY*, 1.6 growth): the only
    /// names its W_NEEDS may state.
    #[must_use]
    pub const fn with_wants(self, want_keys: &'a [Box<str>]) -> Self {
        Self { want_keys, ..self }
    }

    /// The same declaration for an image whose ADDED plane items are `additions` (`Admitted::additions`, assembled
    /// once at admission from its stamp's revision): an ADDED tag outside it is one the image cannot state.
    #[must_use]
    pub const fn with_additions(self, additions: Additions) -> Self {
        Self { additions, ..self }
    }

    /// The ADDED plane items the answering image may state ([`Self::with_additions`]).
    pub const fn additions(self) -> Additions {
        self.additions
    }

    /// Whether `name` is a capacity name (D_WANT_KEY) this plane declared.
    pub fn is_want_key(self, name: &str) -> bool {
        self.want_keys.iter().any(|declared| &**declared == name)
    }

    /// The index of `key` among the PROJECT_FIELD names this plane declared (D_PROJECT_KEY*, in describe
    /// order); `None` when it declared no such name.
    pub fn project_key_index(self, key: &str) -> Option<usize> {
        self.project_keys
            .iter()
            .position(|declared| &**declared == key)
    }

    /// The same declaration with the type of the output document the plane declared (D_OUTPUT_CONTENT_TYPE,
    /// OUTPUT-GATE): the only type its OUTPUT may carry.
    #[must_use]
    pub const fn with_output(self, output_content_type: Option<&'a str>) -> Self {
        Self {
            output_content_type,
            ..self
        }
    }

    /// The type of this plane's OUTPUT (D_OUTPUT_CONTENT_TYPE); `None` = it states none.
    pub const fn output_content_type(self) -> Option<&'a str> {
        self.output_content_type
    }

    /// The type of this plane's CONTENT (D_CONTENT_TYPE); `None` = it states none.
    pub const fn content_type(self) -> Option<&'a str> {
        self.content_type
    }

    pub const fn facts(self) -> u64 {
        self.facts
    }

    /// The usage classes this plane declared (D_USAGE_CLASS*).
    pub const fn classes(self) -> &'a [UsageClass] {
        self.classes
    }
}
