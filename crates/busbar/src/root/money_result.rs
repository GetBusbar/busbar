// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M10 SW-A4: A UNIT-END MONEY RESULT IS NEVER DISCARDED. The native ordinary terminal transfer
//! (`PortBilling::drive_ordinary_terminal`) is made at three sites; each hands its result here. A
//! refusal is logged once (BUSBAR-8034, naming the site and the unit) and counted in
//! `busbar_money_results_refused_total{site}`; success, or no intent elected yet, is silent.
//! Nothing else changes: which entry is installed and the answer stay as they were (the entry
//! keeps its custody and the Node pulse retries the transfer).

use busbar_contract::UnitKey;
use busbar_kernel::plane_driver::NativeAdmissionError;

/// The listener's finish (`ordinary_terminal`, listener_native_data.rs).
pub(crate) const SITE_LISTENER_FINISH: &str = "native_listener_finish";
/// The listener's end of a native unit that published no response head.
pub(crate) const SITE_LISTENER_NO_HEAD: &str = "native_listener_no_head";
/// The Node's terminal stage under the entry lock (`stage_terminal`, plane_node/native.rs).
pub(crate) const SITE_NODE_STAGE: &str = "native_node_stage";

/// Every native ordinary terminal site.
#[cfg(test)]
pub(crate) const MONEY_SITES: [&str; 3] =
    [SITE_LISTENER_FINISH, SITE_LISTENER_NO_HEAD, SITE_NODE_STAGE];

/// The terminal transfer's `result` at `site` for `unit`: a refusal is logged and counted.
#[inline]
pub(crate) fn money_result(
    site: &'static str,
    unit: UnitKey,
    result: &Result<bool, NativeAdmissionError>,
) {
    if let Err(error) = result {
        crate::root::cold::money_result_refused(site, unit.get(), error);
    }
}

#[cfg(test)]
#[path = "money_result_tests.rs"]
mod tests;
