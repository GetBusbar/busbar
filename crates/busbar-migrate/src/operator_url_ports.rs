// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `operator-url-port` (BND-OPERATOR-HOSTS (b), designer 2A-sec 20:27). RED: the pass writes nothing yet.

use busbar_contract::yaml::Pairs;

/// One installed module's declared `fetch` endpoint positions (`D_ENDPOINT_PATH` of purpose `fetch`),
/// as the boot hands them in from the admitted images: every `module:` word the image answers to (its
/// identity and its `former_names`) and each RFC 6901 pointer into an instance's `settings` (`*` = every
/// array element or object member). Core names no module here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FetchPaths {
    /// The `module:` words the image answers to.
    pub words: Vec<String>,
    /// The declared `fetch` pointers, as the image wrote them.
    pub pointers: Vec<String>,
}

/// RED stub: writes nothing.
pub(crate) fn state_ports(root: &mut Pairs, declared: &[FetchPaths], report: &mut Vec<String>) {
    let _ = (root, declared, report);
}

#[cfg(test)]
#[path = "tests/operator_url_ports_tests.rs"]
mod tests;
