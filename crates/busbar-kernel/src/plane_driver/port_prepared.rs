// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A session's frozen usage declaration. (REVIEW M9: the retired attempt preparation facts and their checks are
//! gone with the retired ATTEMPT_USAGE / PREPARED_ESTIMATES words.)

use std::sync::Arc;

use busbar_ports::codec::fallback_usage::Declaration;
use busbar_ports::plane::UsageClass;

use super::{Calls, SessionError, Task, Violation};

#[derive(Debug)]
pub(super) struct FrozenUsage {
    route: Option<u32>,
    origin: Option<crate::plane_driver::route_identity::OriginalPlaneRoute>,
    facts: u64,
    pub(super) classes: Arc<[UsageClass]>,
}

impl FrozenUsage {
    pub(super) fn of(
        calls: &(impl Calls + ?Sized),
        route: Option<u32>,
        origin: Option<crate::plane_driver::route_identity::OriginalPlaneRoute>,
    ) -> Result<Arc<Self>, SessionError> {
        let (facts, classes) = calls.usage_metadata();
        Declaration::new(facts, &classes)
            .map_err(|_| SessionError::Violation(Violation::BadRecords))?;
        Ok(Arc::new(Self {
            route,
            origin,
            facts,
            classes,
        }))
    }

    pub(super) fn declaration(&self) -> Declaration<'_> {
        Declaration::new(self.facts, &self.classes)
            .expect("the immutable declaration was validated before request")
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
