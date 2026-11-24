// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 SW-A4: A UNIT-END MONEY RESULT IS NEVER DISCARDED. The native ordinary terminal transfer
//! (`PortBilling::drive_ordinary_terminal`) is made at three sites; each hands its result here.
//! Every refusal is counted in `busbar_money_results_refused_total{site}`; the BUSBAR-8034 line
//! (naming the site and the unit) is logged ONCE per unit and site, however many retries (designer
//! ruling on the A4 review). Success, or no intent elected yet, is silent. Nothing else changes:
//! which entry is installed and the answer stay as they were (the entry keeps its custody and the
//! Node pulse retries the transfer).
//!
//! The coalescing state is one byte per unit, a bit per site, held by the unit's own terminal
//! slot (`NativeOrdinaryTerminalSlot::money_refusals_logged`): it is freed with the slot when the
//! unit retires, so nothing here grows with the units seen.

use std::sync::atomic::{AtomicU8, Ordering};

use busbar_contract::UnitKey;
use busbar_kernel::plane_driver::NativeAdmissionError;

/// One site of the native ordinary terminal transfer: its counter label and its coalescing bit.
#[derive(Debug)]
pub(crate) struct Site {
    pub(crate) name: &'static str,
    pub(crate) bit: u8,
}

/// The listener's finish (`ordinary_terminal`, listener_native_data.rs).
pub(crate) const SITE_LISTENER_FINISH: Site = Site {
    name: "native_listener_finish",
    bit: 1,
};
/// The listener's end of a native unit that published no response head.
pub(crate) const SITE_LISTENER_NO_HEAD: Site = Site {
    name: "native_listener_no_head",
    bit: 1 << 1,
};
/// The Node's terminal stage under the entry lock (`stage_terminal`, plane_node/native.rs).
pub(crate) const SITE_NODE_STAGE: Site = Site {
    name: "native_node_stage",
    bit: 1 << 2,
};

/// Every native ordinary terminal site.
#[cfg(test)]
pub(crate) const MONEY_SITES: [Site; 3] =
    [SITE_LISTENER_FINISH, SITE_LISTENER_NO_HEAD, SITE_NODE_STAGE];

/// The terminal transfer's `result` at `site` for `unit`, whose coalescing byte is `logged`: a
/// refusal is counted, and logged only the first time at this site for this unit.
#[inline]
pub(crate) fn money_result(
    site: &Site,
    unit: UnitKey,
    logged: &AtomicU8,
    result: &Result<bool, NativeAdmissionError>,
) {
    if let Err(error) = result {
        let first = (logged.fetch_or(site.bit, Ordering::Relaxed) & site.bit) == 0;
        crate::root::cold::money_result_refused(site.name, unit.get(), first, error);
    }
}

#[cfg(test)]
#[path = "money_result_tests.rs"]
mod tests;
