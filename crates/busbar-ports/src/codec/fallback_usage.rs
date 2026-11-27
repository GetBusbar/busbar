// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Validation against one frozen plane declaration. No routing, mutable accounting or settlement.

use super::fallback_wire::words::{tag as retired, FB_ATTEMPT_USAGE, FB_PREPARED_ESTIMATES};
use super::fallback_wire::{self as wire, MAX_USAGE_CLASSES};
pub use super::fallback_wire::{
    AttemptEnd, AttemptUsage, Completeness, Estimate, EstimateValue, PreparedEstimates,
    SelectedResource, UsageSource,
};
use busbar_plugin_sdk::plane::{self as p, tag};
use busbar_plugin_sdk::records::{RecErr, Records};

use crate::plane::UsageClass;
use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::versions::{additions_of, revision_of, Additions};

/// The ADDED plane items an image built at this engine's own plane revision may state.
const ENGINE_ADDITIONS: Additions = additions_of(KindCode::Plane, revision_of(KindCode::Plane));

/// Borrowed from the same admitted instance generation; never reconstructed from output facts.
#[derive(Clone, Copy)]
pub struct Declaration<'a> {
    facts: u64,
    classes: &'a [UsageClass],
    attempt_classes: &'a [Box<str>],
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

/// Host lifecycle facts. This validator does not mint the selected/prepared/committed seal.
#[derive(Clone, Copy)]
pub struct AttemptState {
    /// The preparation ordinal bound by the host's current active attempt seal.
    pub attempt: u32,
    pub exchange: u32,
    pub sealed: bool,
}

fn check(ok: bool) -> Result<(), RecErr> {
    if ok {
        Ok(())
    } else {
        Err(RecErr::Size)
    }
}

impl<'a> Declaration<'a> {
    pub const fn legacy() -> Self {
        Self {
            facts: 0,
            classes: &[],
            attempt_classes: &[],
            project_keys: &[],
            content_type: None,
            output_content_type: None,
            want_keys: &[],
            who: None,
            additions: ENGINE_ADDITIONS,
        }
    }

    pub fn new(
        facts: u64,
        classes: &'a [UsageClass],
        attempt_classes: &'a [Box<str>],
    ) -> Result<Self, RecErr> {
        let usage = facts & FB_ATTEMPT_USAGE != 0;
        check(usage != attempt_classes.is_empty())?;
        if facts & (FB_ATTEMPT_USAGE | FB_PREPARED_ESTIMATES) != 0 {
            check(classes.len() <= MAX_USAGE_CLASSES)?;
            for (index, class) in classes.iter().enumerate() {
                wire::class_text(class.class.as_bytes())?;
                check(!classes[..index].iter().any(|old| old.class == class.class))?;
            }
        }
        check(attempt_classes.len() <= MAX_USAGE_CLASSES)?;
        for (index, class) in attempt_classes.iter().enumerate() {
            wire::class_text(class.as_bytes())?;
            check(
                !attempt_classes[..index].contains(class)
                    && classes.iter().any(|declared| declared.class == *class),
            )?;
        }
        Ok(Self {
            facts,
            classes,
            attempt_classes,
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

    pub fn is_attempt_class(self, class: &str) -> bool {
        self.attempt_classes
            .iter()
            .any(|declared| &**declared == class)
    }

    /// Physical identities (the attempt-owned classes) from this exact validated instance generation. Native names
    /// remain borrowed here; a retained attempt owns bounded copies, never a global intern.
    pub fn physical_classes(self) -> impl Iterator<Item = &'a str> {
        self.attempt_classes.iter().map(|class| &**class)
    }

    /// Validate all preparation facts before any callback or candidate estimate replacement.
    pub fn validate_preparation<'r>(
        self,
        expected: Option<SelectedResource<'_>>,
        records: Records<'r>,
    ) -> Result<Option<PreparedEstimates<'r>>, RecErr> {
        let enabled = self.facts & (FB_ATTEMPT_USAGE | FB_PREPARED_ESTIMATES) != 0;
        let mut selected = None;
        let mut prepared = None;
        let mut declined = false;
        for record in records {
            let record = record?;
            match record.tag {
                retired::SELECTED_RESOURCE => {
                    check(enabled && selected.is_none())?;
                    selected = Some(wire::decode_selected(record)?);
                }
                retired::PREPARED_ESTIMATES => {
                    check(self.facts & FB_PREPARED_ESTIMATES != 0 && prepared.is_none())?;
                    prepared = Some(wire::decode_prepared(record)?);
                }
                tag::ATTEMPT => {
                    let (attempt, _) = record.pod_tail::<p::AttemptRec>()?;
                    declined |= attempt.verdict == p::ATT_DECLINE;
                }
                _ => {}
            }
        }
        if !enabled || declined {
            check(selected.is_none() && prepared.is_none())?;
            return Ok(None);
        }
        let expected = expected.ok_or(RecErr::Size)?;
        expected.validate()?;
        check(selected == Some(expected))?;
        if self.facts & FB_PREPARED_ESTIMATES == 0 {
            return Ok(None);
        }
        let prepared = prepared.ok_or(RecErr::Size)?;
        check(prepared.attempt == expected.attempt && prepared.exchange == expected.exchange)?;
        let mut count = 0;
        for entry in prepared.entries() {
            let entry = entry?;
            check(
                self.classes
                    .iter()
                    .any(|class| &*class.class == entry.class),
            )?;
            count += 1;
        }
        // Structural decoding already rejected duplicates. Equal cardinality now proves complete coverage.
        check(count == self.classes.len())?;
        Ok(Some(prepared))
    }

    /// Call for every session USAGE in an opted-in
    /// forwarded session, before creating/attaching a paid scope or publishing any side effect.
    pub fn validate_session_class(self, class: &str) -> Result<(), RecErr> {
        check(!self.is_attempt_class(class))
    }

    fn validate_current(self, state: AttemptState, attempt: u32) -> Result<(), RecErr> {
        check(
            self.facts & FB_ATTEMPT_USAGE != 0
                && !state.sealed
                && state.exchange == 0
                && attempt == state.attempt,
        )
    }

    pub fn validate_attempt_usage(
        self,
        state: AttemptState,
        usage: AttemptUsage<'_>,
    ) -> Result<(), RecErr> {
        self.validate_current(state, usage.attempt)?;
        check(usage.scale <= 9 && self.is_attempt_class(usage.class))
    }

    /// `reported_classes` must be the current partition's staged SRC_REPORTED presence, including
    /// explicit zero. Floors/estimates must never enter this set. Validate the whole answer first.
    pub fn validate_attempt_end(
        self,
        state: AttemptState,
        end: AttemptEnd,
        reported_classes: &[&str],
    ) -> Result<(), RecErr> {
        self.validate_current(state, end.attempt)?;
        if end.completeness == Completeness::Complete {
            check(
                self.attempt_classes
                    .iter()
                    .all(|class| reported_classes.contains(&&**class)),
            )?;
        }
        Ok(())
    }
}
