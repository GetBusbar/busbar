// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The walk ports' tables, built once per configured walk or published generation.

use busbar_kernel_egress::ports::DestinationId;

use crate::root::egress_ports::{LabelBound, WalkTelemetry};

impl WalkTelemetry {
    /// The members' lane names, gathered once per configured walk.
    #[must_use]
    pub(crate) fn new(names: impl IntoIterator<Item = (DestinationId, String)>) -> Self {
        let names = names.into_iter().collect();
        WalkTelemetry {
            names,
            bound: LabelBound::default(),
        }
    }
}
