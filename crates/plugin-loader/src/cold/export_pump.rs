// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold code of `crate::export_pump`: the text of a refusal or a failed start, spelled only when
//! one happens.

use busbar_ports::PortError;

/// Core's words for a port error: the code only, never the plugin's text (§12.16).
#[cold]
fn why(e: &PortError) -> String {
    match e {
        PortError::Refused { code, .. } => format!("refused, code {code}"),
        PortError::Failed { code, .. } => format!("failed, code {code}"),
        PortError::Call(c) => format!("{c:?}"),
    }
}

/// An instance's render the port refused or failed.
#[cold]
pub(crate) fn render_failed(label: &str, e: &PortError) -> String {
    format!("export instance `{label}` did not render ({})", why(e))
}

/// A pump asked to start twice, or after it stopped.
#[cold]
pub(crate) fn already_started(label: &str) -> String {
    format!("the export pump for `{label}` is already started or stopped")
}

/// A pump whose worker thread the operating system refused.
#[cold]
pub(crate) fn start_failed(label: &str, error: &std::io::Error) -> String {
    format!("the export pump for `{label}` could not start: {error}")
}

/// The name of an instance's pump thread.
#[cold]
pub(crate) fn thread_name(label: &str) -> String {
    format!("export-{label}")
}

/// A hook scrape of an instance that mounts no hook scope.
#[cold]
pub(crate) fn no_hook_families() -> String {
    "this instance renders no hook families".to_string()
}

/// A serve of a route an export instance never owns.
#[cold]
pub(crate) fn serves_no_routes() -> String {
    "a MIN-3 export instance serves no routes of its own".to_string()
}
