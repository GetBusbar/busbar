// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `plane_driver::verify_step`'s off-path code: a seat's Verify, made once as the composition
//! root composes the seat's walk (`busbar::root::plane_seats`), never per request. Every walk of
//! the seat shares what it made.

use std::sync::Arc;

use crate::plane_driver::verify_step::SeatVerify;
use crate::trust::book::TrustBook;
use crate::trust::plane_book::TrustAudit;

impl SeatVerify {
    /// The Verify of plane instance `plane` over the kernel's trust judge `book`.
    #[must_use]
    pub fn new(book: Option<Arc<TrustBook>>, plane: &str) -> Self {
        Self {
            book,
            audit: Arc::new(TrustAudit::tracing()),
            plane: Arc::from(plane),
        }
    }
}
