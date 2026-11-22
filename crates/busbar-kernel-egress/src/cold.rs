// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE EGRESS CRATE'S COLD CODE (LINT-RULES LR-167): refusal text and rare owned copies its
//! request-path modules reach only off the priced path, out of line.

/// The scheme a string CLAIMS, for a refusal message. Nothing is decided from it.
#[cold]
pub(crate) fn scheme_of(url: &str) -> String {
    match url.split_once(':') {
        Some((s, _)) if !s.is_empty() && !s.contains('/') => s.to_ascii_lowercase(),
        _ => String::new(),
    }
}

/// The refusal of a URL that claims no http(s) scheme: the URL as core's one redactor
/// (`abi::host::scrub::mask_url`, IF §12.16) spells it, and the scheme it claims. Spelled only when
/// a URL is refused.
#[cold]
pub(crate) fn scheme_refused(url: &str) -> crate::trust::net::AddressRefusal {
    let masked = busbar_plugin_abi::host_side::scrub::mask_url(url);
    crate::trust::net::AddressRefusal::Scheme {
        url: format!("{masked}"),
        scheme: scheme_of(url),
    }
}

/// The refusal of a URL with no usable host, the URL as core's one redactor spells it. Spelled only
/// when a URL is refused.
#[cold]
pub(crate) fn no_host(url: &str) -> crate::trust::net::AddressRefusal {
    let masked = busbar_plugin_abi::host_side::scrub::mask_url(url);
    crate::trust::net::AddressRefusal::NoHost(format!("{masked}"))
}

/// A destination whose breaker refused a woken wait, dropped from the wait's list: spelled only
/// when a breaker opens under a parked wait.
#[cold]
pub(crate) fn drop_waiting(
    waiting: &mut Vec<crate::ports::DestinationId>,
    destination: crate::ports::DestinationId,
) {
    waiting.retain(|d| *d != destination);
}
