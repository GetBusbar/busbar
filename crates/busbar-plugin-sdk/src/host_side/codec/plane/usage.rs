// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Frozen plane declaration view used by the answer walker to validate plane outputs.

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
    /// Added plane items admitted for the answering image's stamped revision.
    additions: Additions,
    /// `piece` call flags (`P_*`), used to gate `CL_BODY_UNCHANGED` on `P_BODY`.
    piece_flags: u32,
    /// Whether a `request` answer may state its upstream exchange inline (true until the host says otherwise).
    single_ask: bool,
    /// Whether the plane declared `D_ANSWER_SLAB` (fail closed by default).
    answer_slab: bool,
    /// Whether a slab's header items carry the known id its validation matched (not until the host asks).
    known_headers: bool,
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
            piece_flags: 0,
            single_ask: true,
            answer_slab: false,
            known_headers: false,
        }
    }

    /// Creates a declaration from usage `facts` and declared `classes`.
    /// Returns `Result` for caller compatibility; retired attempt facts are already rejected at describe.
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
            piece_flags: 0,
            single_ask: true,
            answer_slab: false,
            known_headers: false,
        })
    }

    /// Attaches declared `D_PROJECT_KEY*` names and `D_CONTENT_TYPE`.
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

    /// Attaches declared `D_WANT_KEY*` capacity names allowed in `W_NEEDS`.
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

    /// Attaches the `piece` call's `P_*` flags so answer validation can gate `CL_BODY_UNCHANGED` on `P_BODY`.
    #[must_use]
    pub const fn with_piece_flags(self, piece_flags: u32) -> Self {
        Self {
            piece_flags,
            ..self
        }
    }

    /// The `piece` call's `P_*` flags attached via [`Self::with_piece_flags`] (0 when not a piece call).
    pub const fn piece_flags(self) -> u32 {
        self.piece_flags
    }

    /// States whether the plane declared `D_SINGLE_ASK`: without it a `request` answer states no upstream head,
    /// carrier or unchanged body.
    #[must_use]
    pub const fn with_single_ask(self, single_ask: bool) -> Self {
        Self { single_ask, ..self }
    }

    /// Whether a `request` answer may state its upstream exchange inline ([`Self::with_single_ask`]).
    pub const fn single_ask(self) -> bool {
        self.single_ask
    }

    /// States whether the plane declared `D_ANSWER_SLAB`: without it `tag::ANSWER_SLAB` faults `UnknownTag`.
    #[must_use]
    pub const fn with_answer_slab(self, answer_slab: bool) -> Self {
        Self {
            answer_slab,
            ..self
        }
    }

    /// Whether this plane declared `D_ANSWER_SLAB` ([`Self::with_answer_slab`]).
    pub const fn answer_slab(self) -> bool {
        self.answer_slab
    }

    /// Asks for `PlaneOut::KnownHeader` wherever a slab's validation matched a nonzero known id to a header's name.
    #[must_use]
    pub const fn with_known_headers(self, known_headers: bool) -> Self {
        Self {
            known_headers,
            ..self
        }
    }

    /// Whether the host asked for known header ids ([`Self::with_known_headers`]).
    pub const fn known_headers(self) -> bool {
        self.known_headers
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

    /// Attaches declared `D_OUTPUT_CONTENT_TYPE` allowed in `OUTPUT`.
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
