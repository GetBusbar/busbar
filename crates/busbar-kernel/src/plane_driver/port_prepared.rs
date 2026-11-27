// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A session's frozen usage declaration and the preparation facts an `upstream` answer states.

use std::sync::Arc;

use busbar_plugin_sdk::plane::{self as p, ATT_DECLINE};
use busbar_plugin_sdk::records::{Records, Reply, Writer};
use busbar_ports::codec::fallback_usage::Declaration;
use busbar_ports::codec::fallback_wire::{self as wire, EstimateValue, SelectedResource};
use busbar_ports::plane::{TargetIn, UsageClass};

use super::{Calls, SessionError, Task, Violation};

#[derive(Debug)]
pub(super) struct FrozenUsage {
    route: Option<u32>,
    origin: Option<crate::plane_driver::route_identity::OriginalPlaneRoute>,
    facts: u64,
    /// The plane's declared classes: its own lists, shared, never copied per session.
    pub(super) classes: Arc<[UsageClass]>,
    attempt_classes: Arc<[Box<str>]>,
}

impl FrozenUsage {
    pub(super) fn of(
        calls: &(impl Calls + ?Sized),
        route: Option<u32>,
        origin: Option<crate::plane_driver::route_identity::OriginalPlaneRoute>,
    ) -> Result<Arc<Self>, SessionError> {
        let (facts, classes, attempt_classes) = calls.usage_metadata();
        Declaration::new(facts, &classes, &attempt_classes)
            .map_err(|_| SessionError::Violation(Violation::BadRecords))?;
        Ok(Arc::new(Self {
            route,
            origin,
            facts,
            classes,
            attempt_classes,
        }))
    }

    pub(super) fn declaration(&self) -> Declaration<'_> {
        Declaration::new(self.facts, &self.classes, &self.attempt_classes)
            .expect("the immutable declaration was validated before request")
    }
}

#[derive(Debug)]
struct Selected {
    attempt: u32,
    exchange: u32,
    resource: Box<str>,
}

#[derive(Debug)]
pub(super) struct Estimates {
    attempt: u32,
    exchange: u32,
    entries: Vec<(Box<str>, EstimateValue)>,
}

#[derive(Debug, Default)]
pub(super) struct PreparationFacts {
    selected: Option<Selected>,
    estimates: Option<Estimates>,
}

impl PreparationFacts {
    pub(super) fn selected(&mut self, selected: SelectedResource<'_>) -> Result<(), Violation> {
        selected.validate().map_err(|_| Violation::BadRecords)?;
        if self.selected.is_some() {
            return Err(Violation::BadRecords);
        }
        self.selected = Some(Selected {
            attempt: selected.attempt,
            exchange: selected.exchange,
            resource: selected.resource.into(),
        });
        Ok(())
    }

    pub(super) fn estimates(
        &mut self,
        estimates: wire::PreparedEstimates<'_>,
    ) -> Result<(), Violation> {
        if self.estimates.is_some() {
            return Err(Violation::BadRecords);
        }
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "once per prepared attempt (a second estimates record is refused above): at most MAX_CLASSES (64) entries of at most 64 class bytes each, refused past it by decode_prepared (busbar-ports/src/codec/fallback_wire.rs) before the adapter hands the record to this sink; the Vec is the kept estimates"
            )
        )]
        let entries = estimates
            .entries()
            .map(|entry| {
                let entry = entry.map_err(|_| Violation::BadRecords)?;
                Ok((entry.class.into(), entry.value))
            })
            .collect::<Result<Vec<_>, Violation>>()?;
        self.estimates = Some(Estimates {
            attempt: estimates.attempt,
            exchange: estimates.exchange,
            entries,
        });
        Ok(())
    }

    pub(super) fn validate(
        &self,
        declaration: Declaration<'_>,
        target: &TargetIn<'_>,
        declined: bool,
    ) -> Result<(), Violation> {
        let expected =
            wire::selected_from_admission(target.admission).map_err(|_| Violation::BadRecords)?;
        if expected.is_some_and(|selected| selected.attempt != target.attempt) {
            return Err(Violation::BadRecords);
        }
        let mut records = Reply::new();
        if let Some(selected) = &self.selected {
            wire::write_selected(
                &mut records,
                SelectedResource {
                    attempt: selected.attempt,
                    exchange: selected.exchange,
                    resource: &selected.resource,
                },
            )
            .map_err(|_| Violation::BadRecords)?;
        }
        if let Some(estimates) = &self.estimates {
            // At most `MAX_USAGE_CLASSES` entries write (more is refused by the write), laid out here.
            let mut entries =
                smallvec::SmallVec::<[wire::Estimate<'_>; wire::MAX_USAGE_CLASSES]>::new();
            entries.extend(
                estimates
                    .entries
                    .iter()
                    .map(|(class, value)| wire::Estimate {
                        class,
                        value: *value,
                    }),
            );
            wire::write_prepared_estimates(
                &mut records,
                SelectedResource {
                    attempt: estimates.attempt,
                    exchange: estimates.exchange,
                    resource: "",
                },
                &entries,
            )
            .map_err(|_| Violation::BadRecords)?;
        }
        if declined {
            records
                .put_pod_tail(
                    p::tag::ATTEMPT,
                    &p::AttemptRec {
                        verdict: ATT_DECLINE,
                        class: 0,
                        retry_after_s: 0,
                    },
                    &[],
                )
                .map_err(|_| Violation::BadRecords)?;
        }
        declaration
            .validate_preparation(expected, Records::new(records.as_bytes()))
            .map_err(|_| Violation::BadRecords)?;
        Ok(())
    }
}

/// The actual retained task's immutable declaration, supplied before its money admission.
/// Clones share the same frozen descriptor; neither names nor caller-provided facts construct it.
#[derive(Clone)]
pub struct RequestDeclaration {
    context: crate::host_services::InvocationContext,
    declaration: Arc<FrozenUsage>,
}

impl RequestDeclaration {
    pub fn original_route(
        &self,
    ) -> Option<&crate::plane_driver::route_identity::OriginalPlaneRoute> {
        self.declaration.origin.as_ref()
    }
    pub fn route(&self) -> u32 {
        self.declaration
            .route
            .expect("a request declaration comes from request(), never probe()")
    }
    pub fn context(&self) -> &crate::host_services::InvocationContext {
        &self.context
    }
    pub fn declaration(&self) -> Declaration<'_> {
        self.declaration.declaration()
    }
    pub fn classes(&self) -> &[UsageClass] {
        &self.declaration.classes
    }
}

impl<K: Calls + ?Sized> Task<'_, K> {
    pub(crate) fn request_declaration(&self) -> Result<RequestDeclaration, SessionError> {
        self.declaration.route.ok_or(SessionError::NotDriven)?;
        Ok(RequestDeclaration {
            context: self.invocation.clone().ok_or(SessionError::NotDriven)?,
            declaration: Arc::clone(&self.declaration),
        })
    }
}
