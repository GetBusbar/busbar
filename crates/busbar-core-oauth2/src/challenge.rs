// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The 401 challenge of a route whose chain admits core-issued credentials (OAUTH-CORE section 3):
//! core renders it, no plugin instance states it. It points a client at the protected resource
//! metadata of the route's resource (RFC 9728 section 5.1), which names this deployment as the
//! authorization server a credential for that resource is obtained from.

/// RFC 9728 section 3.1: the well-known URI string a protected resource's metadata is published
/// under, inserted between the resource identifier's host and its path.
pub(crate) const WELL_KNOWN: &str = "/.well-known/oauth-protected-resource";

/// The challenge for a route bound to `audience` ([`busbar_kernel::issuer::seam::IssuerSeam::challenge`]):
/// `Bearer resource_metadata="<metadata URL>"` (RFC 6750 section 3, RFC 9728 section 5.1). `None`
/// for an audience no metadata URL can be built from, or one that cannot be quoted in the header.
pub(crate) fn seam_challenge(audience: &str) -> Option<String> {
    let url = metadata_url(audience)?;
    Some(format!("Bearer resource_metadata=\"{url}\""))
}

/// The metadata URL of the resource `resource` (RFC 9728 section 3.1): the well-known string
/// inserted between the host and the path and/or query, a terminating `/` after the host removed
/// first. `None` for anything but an absolute http(s) URI naming a host with no fragment (RFC 8707
/// section 2), or one holding a byte a quoted header parameter cannot carry.
pub(crate) fn metadata_url(resource: &str) -> Option<String> {
    let (scheme, rest) = resource.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
        return None;
    }
    let at = rest.find(['/', '?']).unwrap_or(rest.len());
    let (host, tail) = rest.split_at(at);
    if host.is_empty()
        || resource.contains('#')
        || !resource
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
    {
        return None;
    }
    let tail = match tail.strip_prefix('/') {
        Some(after) if after.is_empty() || after.starts_with('?') => after,
        _ => tail,
    };
    Some(format!("{scheme}://{host}{WELL_KNOWN}{tail}"))
}
