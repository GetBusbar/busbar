// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// The labels core writes on every plugin metric (IF §12.17), defined with the recorder.
pub use busbar_ports::metric::{INSTANCE_LABEL, KIND_LABEL};

/// An opaque budget group. The composition root reuses one owner for every
/// instance of an implementation, including replacements. This is not authority.
#[derive(Clone, Debug)]
pub struct ObservationOwner(std::sync::Arc<()>);
impl Default for ObservationOwner {
    fn default() -> Self {
        Self(std::sync::Arc::new(()))
    }
}
impl PartialEq for ObservationOwner {
    fn eq(&self, other: &Self) -> bool {
        std::sync::Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for ObservationOwner {}
impl std::hash::Hash for ObservationOwner {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        std::hash::Hash::hash(&std::sync::Arc::as_ptr(&self.0), state);
    }
}

pub(crate) const MAX_DIAG_MESSAGE_CHARS: usize = 300;

pub(crate) const MAX_DIAG_FIELD_CHARS: usize = 64;

#[cfg(test)]
#[path = "tests/observe_tests.rs"]
mod tests;
